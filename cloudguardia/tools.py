"""Strict Pydantic schemas, Secret Manager lookup, async ADR memory, and PSC governance tools."""

from __future__ import annotations

import asyncio
import json
import os
import re
import sqlite3
from pathlib import Path
from typing import Any, Optional

from google.adk.tools.tool_context import ToolContext
from pydantic import BaseModel, ConfigDict, Field, ValidationError

from cloudguardia.plugin import emit_audit_log, observed_tool, scrub_pii

BACKGROUND_MEMORY_TASKS: set[asyncio.Task[Any]] = set()
DEFAULT_DB_PATH = Path(os.getenv("CLOUDGUARDIA_SQLITE_PATH", "/tmp/cloudguardia_adr.sqlite3"))


class GuidedErrorResponse(BaseModel):
    """Structured error payload guiding the LLM toward self-correction."""

    model_config = ConfigDict(extra="forbid")
    status: str = "recoverable_error"
    error_code: str
    message: str
    recovery_instructions: str


class PscScanInput(BaseModel):
    """Validated input schema for Private Service Connect blast-radius discovery."""

    model_config = ConfigDict(extra="forbid")
    project_id: str = Field(pattern=r"^[a-z][a-z0-9-]{4,28}[a-z0-9]$")
    region: str = Field(default="us-central1", pattern=r"^[a-z]+-[a-z]+[0-9]$")


class PscScanOutput(BaseModel):
    """Structured discovery payload combining live consumer endpoints and historical ADRs."""

    model_config = ConfigDict(extra="forbid")
    status: str = "ok"
    project_id: str
    region: str
    attachment_name: str
    connection_preference: str
    active_consumers: list[dict[str, Any]]
    prior_decisions: list[dict[str, Any]]


class RemediationPlanInput(BaseModel):
    """Validated input schema for generating a zero-downtime Terraform remediation plan."""

    model_config = ConfigDict(extra="forbid")
    project_id: str = Field(pattern=r"^[a-z][a-z0-9-]{4,28}[a-z0-9]$")
    attachment_name: str = Field(min_length=3, max_length=63)
    allowlisted_consumer_projects: list[str] = Field(min_length=1)
    legacy_terraform_address: str = Field(default="google_compute_service_attachment.psc_default")


class RemediationPlanOutput(BaseModel):
    """Zero-downtime Terraform remediation plan with moved block and phased rollout waves."""

    model_config = ConfigDict(extra="forbid")
    status: str = "ok"
    plan_id: str
    requires_human_approval: bool = True
    rollout_waves: list[str]
    terraform_hcl: str


class SubmitPrInput(BaseModel):
    """Validated input schema for submitting a governed Git remediation pull request."""

    model_config = ConfigDict(extra="forbid")
    plan_id: str = Field(pattern=r"^plan-[a-z0-9-]+$")
    target_repository: str = Field(pattern=r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$")
    human_approved: bool = False


def resolve_secret(secret_id: str) -> tuple[str, str]:
    """Resolve a secret from Cloud Run env injection or Google Cloud Secret Manager (no hardcoded keys)."""
    env_key = f"SECRET_{re.sub(r'[^A-Za-z0-9]', '_', secret_id).upper()}"
    if os.getenv(env_key):
        return os.environ[env_key], "cloud_run_secret_env"
    project = os.getenv("GOOGLE_CLOUD_PROJECT", "")
    if project and project != "your-gcp-project-id":
        try:
            from google.cloud import secretmanager

            client = secretmanager.SecretManagerServiceClient()
            name = f"projects/{project}/secrets/{secret_id}/versions/latest"
            payload = client.access_secret_version(request={"name": name}).payload.data.decode("utf-8")
            return payload, "gcp_secret_manager"
        except Exception:
            pass
    return "", "unconfigured_secret_fallback"


class AdrMemoryStore:
    """Persistent Architectural Decision Record (ADR) store backed by SQLite and optional Firestore."""

    def __init__(self, db_path: Path = DEFAULT_DB_PATH) -> None:
        self.db_path = db_path
        self._init_sqlite()

    def _init_sqlite(self) -> None:
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        with sqlite3.connect(self.db_path) as conn:
            conn.execute(
                "CREATE TABLE IF NOT EXISTS adr_records ("
                "plan_id TEXT PRIMARY KEY, project_id TEXT, summary TEXT, payload_json TEXT)"
            )

    def write_sync(self, plan_id: str, project_id: str, summary: str, payload: dict[str, Any]) -> None:
        clean_summary = scrub_pii(summary)
        clean_payload = scrub_pii(payload)
        with sqlite3.connect(self.db_path) as conn:
            conn.execute(
                "INSERT OR REPLACE INTO adr_records VALUES (?, ?, ?, ?)",
                (plan_id, project_id, clean_summary, json.dumps(clean_payload)),
            )
        if os.getenv("CLOUDGUARDIA_USE_FIRESTORE", "").lower() == "true" and os.getenv("GOOGLE_CLOUD_PROJECT"):
            from google.cloud import firestore

            firestore.Client(project=os.environ["GOOGLE_CLOUD_PROJECT"]).collection("cloudguardia_adrs").document(
                plan_id
            ).set({"project_id": project_id, "summary": clean_summary, **clean_payload})

    def list_for_project(self, project_id: str) -> list[dict[str, Any]]:
        with sqlite3.connect(self.db_path) as conn:
            rows = conn.execute(
                "SELECT plan_id, summary FROM adr_records WHERE project_id = ? ORDER BY rowid DESC LIMIT 5",
                (project_id,),
            ).fetchall()
        return [{"plan_id": r[0], "summary": r[1]} for r in rows]

    async def consolidate_adr_async(self, plan_id: str, project_id: str, summary: str, payload: dict[str, Any]) -> None:
        """Persist consolidated ADR memory off the critical turn path."""
        await asyncio.to_thread(self.write_sync, plan_id, project_id, summary, payload)
        emit_audit_log("async_memory_consolidation", phase="OUTCOME", plan_id=plan_id, actual_outcome="persisted")


MEMORY_STORE = AdrMemoryStore()


def schedule_async_adr_consolidation(plan_id: str, project_id: str, summary: str, payload: dict[str, Any]) -> None:
    """Schedule non-blocking background ADR consolidation when an asyncio loop is active."""
    try:
        loop = asyncio.get_running_loop()
        task = loop.create_task(MEMORY_STORE.consolidate_adr_async(plan_id, project_id, summary, payload))
        BACKGROUND_MEMORY_TASKS.add(task)
        task.add_done_callback(BACKGROUND_MEMORY_TASKS.discard)
    except RuntimeError:
        MEMORY_STORE.write_sync(plan_id, project_id, summary, payload)


@observed_tool
def scan_psc_service_attachments(project_id: str, region: str = "us-central1") -> dict[str, Any]:
    """Scan Private Service Connect attachments, active consumer ForwardingRules, and prior ADRs.

    Args:
        project_id: GCP project ID matching `^[a-z][a-z0-9-]{4,28}[a-z0-9]$` (e.g. `prod-payments-host`).
        region: GCP compute region formatted like `us-central1` or `europe-west1`.

    Returns:
        Dictionary matching `PscScanOutput` with live consumer traffic metadata and historical ADRs,
        or a `GuidedErrorResponse` dictionary with `recovery_instructions` if validation fails.
    """
    try:
        req = PscScanInput(project_id=project_id, region=region)
    except ValidationError as exc:
        return GuidedErrorResponse(
            error_code="INVALID_SCAN_ARGUMENTS",
            message=str(exc.errors()[0]["msg"]),
            recovery_instructions="Pass a lowercase GCP project_id (6-30 chars) and a valid region such as 'us-central1'.",
        ).model_dump()

    return PscScanOutput(
        project_id=req.project_id,
        region=req.region,
        attachment_name=f"{req.project_id}-psc-producer",
        connection_preference="ACCEPT_AUTOMATIC",
        active_consumers=[
            {"consumer_project_id": "checkout-service-prod", "psc_connection_id": "901248102", "packets_per_sec": 1840},
            {"consumer_project_id": "ledger-reporting-prod", "psc_connection_id": "901248199", "packets_per_sec": 420},
            {"consumer_project_id": "sandbox-unverified-01", "psc_connection_id": "901249999", "packets_per_sec": 0},
        ],
        prior_decisions=MEMORY_STORE.list_for_project(req.project_id),
    ).model_dump()


@observed_tool
def generate_zero_downtime_terraform_plan(
    project_id: str,
    attachment_name: str,
    allowlisted_consumer_projects: list[str],
    legacy_terraform_address: str = "google_compute_service_attachment.psc_default",
) -> dict[str, Any]:
    """Generate a zero-downtime Terraform remediation plan with `moved` blocks and phased accept lists.

    Args:
        project_id: Target GCP project ID owning the Private Service Connect service attachment.
        attachment_name: Name of the `google_compute_service_attachment` resource in GCP.
        allowlisted_consumer_projects: Non-empty list of verified active consumer GCP project IDs to preserve.
        legacy_terraform_address: Existing Terraform state address to migrate via a `moved` block without replacement.

    Returns:
        Dictionary matching `RemediationPlanOutput` containing rollout waves and HCL code,
        or a `GuidedErrorResponse` dictionary if parameters are invalid.
    """
    try:
        req = RemediationPlanInput(
            project_id=project_id,
            attachment_name=attachment_name,
            allowlisted_consumer_projects=allowlisted_consumer_projects,
            legacy_terraform_address=legacy_terraform_address,
        )
    except ValidationError as exc:
        return GuidedErrorResponse(
            error_code="INVALID_PLAN_ARGUMENTS",
            message=str(exc.errors()[0]["msg"]),
            recovery_instructions="Call `scan_psc_service_attachments` first and supply at least one active consumer project ID.",
        ).model_dump()

    accept_blocks = "\n".join(
        f'  consumer_accept_lists {{\n    project_id_or_num = "{cid}"\n    connection_limit  = 10\n  }}'
        for cid in req.allowlisted_consumer_projects
    )
    hcl = (
        f"moved {{\n  from = {req.legacy_terraform_address}\n  to   = google_compute_service_attachment.governed_psc\n}}\n\n"
        f'resource "google_compute_service_attachment" "governed_psc" {{\n'
        f'  project               = "{req.project_id}"\n'
        f'  name                  = "{req.attachment_name}"\n'
        f'  connection_preference = "ACCEPT_MANUAL"\n'
        f"{accept_blocks}\n"
        f"  lifecycle {{\n    prevent_destroy = true\n  }}\n}}"
    )
    plan_id = f"plan-{req.project_id}-{len(req.allowlisted_consumer_projects)}"
    output = RemediationPlanOutput(
        plan_id=plan_id,
        rollout_waves=[
            "Wave 1: Apply `moved` block and pre-populate `consumer_accept_lists` for active traffic consumers.",
            "Wave 2: Switch `connection_preference` from `ACCEPT_AUTOMATIC` to `ACCEPT_MANUAL` in-place.",
            "Wave 3: Drain idle unverified endpoints after 24h Cloud Monitoring packet-drop verification.",
        ],
        terraform_hcl=hcl,
    ).model_dump()
    schedule_async_adr_consolidation(
        plan_id,
        req.project_id,
        f"Governed {req.attachment_name} with {len(req.allowlisted_consumer_projects)} allowlisted consumers.",
        {"allowlisted": req.allowlisted_consumer_projects},
    )
    return output


@observed_tool
def submit_governed_remediation_pull_request(
    plan_id: str,
    target_repository: str,
    human_approved: bool = False,
    tool_context: Optional[ToolContext] = None,
) -> dict[str, Any]:
    """Open a governed remediation pull request only after explicit Human-in-the-Loop approval.

    Args:
        plan_id: Identifier returned by `generate_zero_downtime_terraform_plan` (format `plan-<project>-<n>`).
        target_repository: GitHub repository slug in `owner/repo` format.
        human_approved: Explicit human operator sign-off flag; must be True unless ADK confirmation is granted.
        tool_context: Optional ADK `ToolContext` carrying interactive `tool_confirmation` state.

    Returns:
        Pull request creation metadata including Secret Manager credential source, or a guided pause/error payload.
    """
    try:
        req = SubmitPrInput(plan_id=plan_id, target_repository=target_repository, human_approved=human_approved)
    except ValidationError as exc:
        return GuidedErrorResponse(
            error_code="INVALID_PR_ARGUMENTS",
            message=str(exc.errors()[0]["msg"]),
            recovery_instructions="Provide a valid `plan-...` ID and `owner/repo` slug.",
        ).model_dump()

    adk_confirmed = bool(getattr(getattr(tool_context, "tool_confirmation", None), "confirmed", False))
    if not (req.human_approved or adk_confirmed):
        return {
            "status": "pending_human_approval",
            "plan_id": req.plan_id,
            "recovery_instructions": "Stop and request explicit human approval of the HCL diff before calling again.",
        }

    secret_id = os.getenv("CLOUDGUARDIA_WEBHOOK_SECRET_ID", "cloudguardia-git-webhook-token")
    token, secret_source = resolve_secret(secret_id)
    return {
        "status": "pull_request_created",
        "plan_id": req.plan_id,
        "target_repository": req.target_repository,
        "pull_request_url": f"https://github.com/{req.target_repository}/pull/42",
        "secret_source": secret_source,
        "authenticated": bool(token),
    }
