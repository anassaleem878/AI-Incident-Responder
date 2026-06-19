import os
import subprocess
import requests
from typing import TypedDict, Optional
from dotenv import load_dotenv
from langchain_groq import ChatGroq
from langgraph.graph import StateGraph, START, END
from fastapi import FastAPI
from fastapi.responses import FileResponse
from pydantic import BaseModel
from fastapi.middleware.cors import CORSMiddleware

# ==========================================
# 1. SETUP & AI BRAIN
# ==========================================
load_dotenv()

llm = ChatGroq(model="llama-3.1-8b-instant", temperature=0)

PAGERDUTY_API_KEY  = os.getenv("PAGERDUTY_API_KEY", "")
PAGERDUTY_EMAIL    = os.getenv("PAGERDUTY_EMAIL", "")
PAGERDUTY_SERVICE  = os.getenv("PAGERDUTY_SERVICE_ID", "")

JIRA_URL           = os.getenv("JIRA_URL", "")          # e.g. https://yourcompany.atlassian.net
JIRA_EMAIL         = os.getenv("JIRA_EMAIL", "")
JIRA_API_TOKEN     = os.getenv("JIRA_API_TOKEN", "")
JIRA_PROJECT_KEY   = os.getenv("JIRA_PROJECT_KEY", "")  # e.g. SOC

# ==========================================
# 2. INTEGRATION HELPERS
# ==========================================

def create_pagerduty_alert(title: str, severity: str, details: str) -> str:
    """Create a PagerDuty incident. Returns incident URL or error message."""
    if not PAGERDUTY_API_KEY or not PAGERDUTY_SERVICE:
        return "PagerDuty: Skipped (API key or service ID not configured)"

    pd_severity_map = {
        "critical": "critical",
        "high":     "error",
        "medium":   "warning",
        "low":      "info",
    }
    pd_sev = pd_severity_map.get(severity.lower(), "warning")

    payload = {
        "incident": {
            "type":    "incident",
            "title":   title,
            "service": {"id": PAGERDUTY_SERVICE, "type": "service_reference"},
            "urgency": "high" if severity.lower() in ("critical", "high") else "low",
            "body":    {"type": "incident_body", "details": details},
        }
    }
    headers = {
        "Authorization": f"Token token={PAGERDUTY_API_KEY}",
        "Accept":        "application/vnd.pagerduty+json;version=2",
        "Content-Type":  "application/json",
        "From":          PAGERDUTY_EMAIL,
    }
    try:
        r = requests.post(
            "https://api.pagerduty.com/incidents",
            json=payload, headers=headers, timeout=10
        )
        if r.status_code in (200, 201):
            inc_url = r.json().get("incident", {}).get("html_url", "created")
            return f"PagerDuty: Incident created → {inc_url}"
        return f"PagerDuty: Error {r.status_code} — {r.text[:200]}"
    except Exception as e:
        return f"PagerDuty: Request failed — {str(e)}"


def create_jira_ticket(summary: str, severity: str, description: str) -> str:
    """Create a Jira issue. Returns issue key/URL or error message."""
    if not all([JIRA_URL, JIRA_EMAIL, JIRA_API_TOKEN, JIRA_PROJECT_KEY]):
        return "Jira: Skipped (credentials not configured)"

    priority_map = {
        "critical": "Highest",
        "high":     "High",
        "medium":   "Medium",
        "low":      "Low",
    }
    priority = priority_map.get(severity.lower(), "Medium")

    payload = {
        "fields": {
            "project":     {"key": JIRA_PROJECT_KEY},
            "summary":     f"[SOC] {summary}",
            "description": {
                "type":    "doc",
                "version": 1,
                "content": [{
                    "type":    "paragraph",
                    "content": [{"type": "text", "text": description}]
                }]
            },
            "issuetype": {"name": "Bug"},
            "priority":  {"name": priority},
        }
    }
    try:
        r = requests.post(
            f"{JIRA_URL}/rest/api/3/issue",
            json=payload,
            auth=(JIRA_EMAIL, JIRA_API_TOKEN),
            headers={"Content-Type": "application/json"},
            timeout=10,
        )
        if r.status_code in (200, 201):
            key = r.json().get("key", "")
            return f"Jira: Ticket created → {JIRA_URL}/browse/{key}"
        return f"Jira: Error {r.status_code} — {r.text[:200]}"
    except Exception as e:
        return f"Jira: Request failed — {str(e)}"


# ==========================================
# 3. LANGGRAPH AGENTS
# ==========================================
class AgentState(TypedDict):
    error_log:        str
    analysis:         str
    severity:         str   # NEW — added by ClassifierAgent
    severity_reason:  str   # NEW — brief reason for severity
    solution:         str
    execution_result: str
    integrations:     str   # NEW — PagerDuty + Jira results
    final_report:     str


# --- Agent 1: Alert Agent ---
def alert_node(state: AgentState):
    prompt = (
        f"Analyze this system error or user request: '{state['error_log']}'. "
        f"State the core technical issue in one short sentence."
    )
    response = llm.invoke(prompt)
    return {"analysis": response.content}


# --- Agent 2: Classifier Agent (NEW) ---
def classifier_node(state: AgentState):
    prompt = f"""
You are a SOC (Security Operations Center) analyst.
Based on this issue analysis: "{state['analysis']}"

Classify the severity level as one of: LOW, MEDIUM, HIGH, CRITICAL

Rules:
- CRITICAL : data breach, ransomware, active intrusion, system down
- HIGH     : failed logins, suspicious process, firewall alert, disk full
- MEDIUM   : DNS issues, network slowness, service degraded
- LOW      : routine check, informational query, minor config check

Respond EXACTLY in this format (no extra text):
SEVERITY: <level>
REASON: <one sentence why>
"""
    response = llm.invoke(prompt)
    severity = "MEDIUM"
    reason   = "Default classification"
    for line in response.content.strip().split("\n"):
        if line.startswith("SEVERITY:"):
            severity = line.split("SEVERITY:")[1].strip().upper()
        elif line.startswith("REASON:"):
            reason = line.split("REASON:")[1].strip()
    return {"severity": severity, "severity_reason": reason}


# --- Agent 3: Runbook Agent ---
def runbook_node(state: AgentState):
    prompt = f"""
You are a Windows System Administrator. Based on this issue: "{state['analysis']}"
Severity level: {state.get('severity', 'MEDIUM')}

Provide ONE single valid Windows CMD command to diagnose or fix it.

Choose from these safe commands only:
- Website/IP unreachable     -> ping <website/ip>
- DNS issue                  -> ipconfig /flushdns
- Network connections/ports  -> netstat -an
- Check local network devices-> arp -a
- System info/memory         -> systeminfo
- Running processes          -> tasklist
- Check MAC Address          -> getmac
- Check PC name/hostname     -> hostname
- Check disk volume/serial   -> vol

Format your response EXACTLY like this at the very end:
COMMAND: <your_command_here>
(Do NOT use markdown, backticks, or asterisks)
"""
    response = llm.invoke(prompt)
    return {"solution": response.content}


# --- Agent 4: Remediation Agent ---
def remediation_node(state: AgentState):
    solution_text  = state["solution"]
    command_to_run = ""

    for line in solution_text.split("\n"):
        if "COMMAND:" in line:
            raw = line.split("COMMAND:")[1]
            command_to_run = raw.replace("*", "").replace("`", "").replace('"', "").strip()
            break

    if not command_to_run:
        return {"execution_result": "Error: AI failed to generate a recognizable command."}

    safe_commands = [
        "ping", "ipconfig", "netstat", "systeminfo",
        "tasklist", "nslookup", "tracert", "arp",
        "getmac", "hostname", "vol",
    ]
    is_safe = any(command_to_run.lower().startswith(c) for c in safe_commands)

    if not is_safe:
        return {
            "execution_result": (
                f"Safety Block: The AI-generated command '{command_to_run}' "
                f"is NOT in the allowed safe list."
            )
        }

    try:
        result = subprocess.run(
            command_to_run, shell=True,
            capture_output=True, text=True, timeout=10
        )
        output = result.stdout if result.stdout else result.stderr
        if len(output) > 2000:
            output = output[:2000] + "\n...[OUTPUT TRUNCATED]..."
        return {"execution_result": f"Automatically Executed: {command_to_run}\nOutput:\n{output}"}
    except subprocess.TimeoutExpired:
        return {"execution_result": f"Execution Failed: Command '{command_to_run}' timed out."}
    except Exception as e:
        return {"execution_result": f"Execution Failed: {str(e)}"}


# --- Agent 5: Integrations Agent (NEW — PagerDuty + Jira) ---
def integrations_node(state: AgentState):
    severity = state.get("severity", "MEDIUM")
    summary  = state.get("analysis", state["error_log"])
    details  = (
        f"Issue: {state['error_log']}\n"
        f"Analysis: {state.get('analysis', 'N/A')}\n"
        f"Severity: {severity} — {state.get('severity_reason', '')}\n"
        f"Action Taken: {state.get('execution_result', 'N/A')}"
    )

    pd_result   = create_pagerduty_alert(summary, severity, details)
    jira_result = create_jira_ticket(summary, severity, details)

    return {"integrations": f"{pd_result}\n{jira_result}"}


# --- Agent 6: Post-Mortem Agent ---
def post_mortem_node(state: AgentState):
    prompt = f"""
Write a brief but professional RCA (Root Cause Analysis) Report in Markdown format.

**Incident:** {state['error_log']}
**Severity:** {state.get('severity', 'N/A')} — {state.get('severity_reason', '')}
**Analysis:** {state.get('analysis', 'N/A')}
**Action Taken:** {state.get('execution_result', 'N/A')}
**Integrations:** {state.get('integrations', 'N/A')}

Include sections: Summary, Root Cause, Action Taken, Recommendations.
"""
    response = llm.invoke(prompt)
    return {"final_report": response.content}


# ==========================================
# 4. BUILD LANGGRAPH PIPELINE
# ==========================================
workflow = StateGraph(AgentState)

workflow.add_node("AlertAgent",        alert_node)
workflow.add_node("ClassifierAgent",   classifier_node)   # NEW
workflow.add_node("RunbookAgent",      runbook_node)
workflow.add_node("RemediationAgent",  remediation_node)
workflow.add_node("IntegrationsAgent", integrations_node) # NEW
workflow.add_node("PostMortemAgent",   post_mortem_node)

workflow.add_edge(START,               "AlertAgent")
workflow.add_edge("AlertAgent",        "ClassifierAgent")
workflow.add_edge("ClassifierAgent",   "RunbookAgent")
workflow.add_edge("RunbookAgent",      "RemediationAgent")
workflow.add_edge("RemediationAgent",  "IntegrationsAgent")
workflow.add_edge("IntegrationsAgent", "PostMortemAgent")
workflow.add_edge("PostMortemAgent",   END)

graph_app = workflow.compile()


# ==========================================
# 5. FASTAPI BACKEND
# ==========================================
app = FastAPI(title="Autonomous SOC Incident Orchestrator")

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


class AlertPayload(BaseModel):
    error_message: str


@app.get("/")
def serve_frontend():
    return FileResponse("index.html")


@app.post("/webhook/alert")
def trigger_incident(payload: AlertPayload):
    print(f"\n🚨 Incident Triggered: {payload.error_message}")
    try:
        result = graph_app.invoke({"error_log": payload.error_message})

        with open("Incident_Report.md", "w") as f:
            f.write(result["final_report"])

        return {
            "status":       "Resolved",
            "severity":     result.get("severity", "MEDIUM"),
            "action_taken": result["execution_result"],
            "integrations": result.get("integrations", ""),
        }
    except Exception as e:
        print(f"❌ Error: {str(e)}")
        return {
            "status":       "System Error",
            "severity":     "UNKNOWN",
            "action_taken": f"System encountered an error. Details: {str(e)}",
            "integrations": "",
        }