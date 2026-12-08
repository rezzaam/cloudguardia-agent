"""CloudGuardia multi-agent ADK orchestration, strategic model routing, and context compaction."""

from __future__ import annotations

import os

from google.adk.agents import LlmAgent, SequentialAgent
from google.adk.agents.context_cache_config import ContextCacheConfig
from google.adk.apps.app import App, EventsCompactionConfig
from google.adk.sessions.sqlite_session_service import SqliteSessionService
from google.adk.tools.function_tool import FunctionTool

from cloudguardia.plugin import AgentOpsPlugin
from cloudguardia.tools import (
    generate_zero_downtime_terraform_plan,
    scan_psc_service_attachments,
    submit_governed_remediation_pull_request,
)

CONSTITUTIONAL_SYSTEM_PROMPT = """You are CloudGuardia, a Principal GCP Cloud Security & Terraform Governance Architect.

CONSTITUTION & DOMAIN RULES:
1. Bridge Runtime vs. IaC: Security Command Center flags overly permissive `ACCEPT_AUTOMATIC` Private Service Connect
   (PSC) attachments, while static `terraform validate`/`vet` lacks live consumer traffic context. Always inspect active
   consumer ForwardingRules (`packets_per_sec > 0`) before proposing policy changes.
2. Zero-Downtime State Surgery: Never propose destructive resource replacement or `terraform destroy`. Always emit
   Terraform `moved` blocks, `lifecycle { prevent_destroy = true }`, and phased `consumer_accept_lists`.
3. Human-in-the-Loop (HITL) Mandate: Never execute `submit_governed_remediation_pull_request` without presenting the
   3-wave rollout plan and HCL diff and obtaining explicit human confirmation.
4. Security & Privacy Hygiene: Never output raw credentials, API keys, or unredacted operator PII.
"""

FLASH_MODEL = os.getenv("CLOUDGUARDIA_FLASH_MODEL", "gemini-3-flash-preview")
PRO_MODEL = os.getenv("CLOUDGUARDIA_PRO_MODEL", "gemini-3.1-pro-preview")

blast_radius_discovery_agent = LlmAgent(
    name="blast_radius_discovery_agent",
    model=FLASH_MODEL,
    description="Fast runtime PSC consumer discovery and historical ADR lookup using Gemini Flash.",
    instruction=(
        f"{CONSTITUTIONAL_SYSTEM_PROMPT}\n"
        "Role: Call `scan_psc_service_attachments`, separate active traffic consumers (`packets_per_sec > 0`) from "
        "idle endpoints, and pass verified consumer project IDs to the planner."
    ),
    tools=[scan_psc_service_attachments],
    output_key="blast_radius_report",
)

terraform_remediation_planner_agent = LlmAgent(
    name="terraform_remediation_planner_agent",
    model=PRO_MODEL,
    description="Zero-downtime Terraform HCL state migration planner using Gemini Pro.",
    instruction=(
        f"{CONSTITUTIONAL_SYSTEM_PROMPT}\n"
        "Role: Read `{blast_radius_report?}` and call `generate_zero_downtime_terraform_plan` for active consumers only."
    ),
    tools=[generate_zero_downtime_terraform_plan],
    output_key="remediation_plan",
)

zero_downtime_governance_pipeline = SequentialAgent(
    name="zero_downtime_governance_pipeline",
    description="Sequential discovery-to-Terraform remediation workflow.",
    sub_agents=[blast_radius_discovery_agent, terraform_remediation_planner_agent],
)

governed_pr_tool = FunctionTool(
    submit_governed_remediation_pull_request,
    require_confirmation=lambda **kwargs: not kwargs.get("human_approved", False),
)

root_agent = LlmAgent(
    name="cloudguardia_coordinator",
    model=PRO_MODEL,
    description="Coordinator routing PSC governance audits and enforcing HITL pull-request approval.",
    instruction=(
        f"{CONSTITUTIONAL_SYSTEM_PROMPT}\n"
        "Delegate audits to `zero_downtime_governance_pipeline`. Present the HCL diff and rollout waves clearly, "
        "and invoke `submit_governed_remediation_pull_request` only after explicit human approval."
    ),
    sub_agents=[zero_downtime_governance_pipeline],
    tools=[governed_pr_tool],
)

app = App(
    name="cloudguardia",
    root_agent=root_agent,
    plugins=[AgentOpsPlugin()],
    events_compaction_config=EventsCompactionConfig(
        compaction_interval=5,
        overlap_size=2,
        token_threshold=16000,
        event_retention_size=4,
    ),
    context_cache_config=ContextCacheConfig(cache_intervals=10, ttl_seconds=1800, min_tokens=2048),
)


def create_persistent_session_service(db_path: str | None = None) -> SqliteSessionService:
    """Create a persistent SQLite ADK session service storing conversation state across turns."""
    resolved_path = db_path or os.getenv("CLOUDGUARDIA_SESSION_DB_PATH", "/tmp/cloudguardia_sessions.sqlite3")
    return SqliteSessionService(db_path=resolved_path)
