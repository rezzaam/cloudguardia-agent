# CloudGuardia — Zero-Downtime GCP PSC & Terraform Governance Agent

**CloudGuardia** is a lean multi-agent governance system built with the **Google Agent Development Kit (ADK)** on **Vertex AI**. It closes the operational gap between **Security Command Center (SCC)** (which flags `ACCEPT_AUTOMATIC` Private Service Connect attachments without knowing Terraform state) and static **`terraform validate` / `gcloud beta terraform vet`** (which cannot see live consumer `ForwardingRule` packet rates).

```mermaid
flowchart LR
    U["Security / Platform Engineer"] --> C["cloudguardia_coordinator<br/>(LlmAgent · gemini-3.1-pro-preview)"]
    C --> P["zero_downtime_governance_pipeline<br/>(SequentialAgent)"]
    P --> D["blast_radius_discovery_agent<br/>(gemini-3-flash-preview)"]
    P --> R["terraform_remediation_planner_agent<br/>(gemini-3.1-pro-preview)"]
    D -->|scan_psc_service_attachments| M[("SQLite / Firestore<br/>Async ADR Memory")]
    R -->|generate_zero_downtime_terraform_plan| M
    C -->|HITL Approval Gate| G["submit_governed_remediation_pull_request<br/>(FunctionTool require_confirmation=True)"]
```

## Quickstart & Agent CLI (`adk`) Usage

```bash
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
cp .env.example .env  # Set GOOGLE_CLOUD_PROJECT to your Vertex AI project

# Launch interactive ADK Web UI or CLI runner
adk web .
adk run cloudguardia

# Run automated Golden Dataset & 5-Pillar AgentOps verification suite
pytest -v

# Deploy to Cloud Run via Agent CLI or Terraform IaC
adk deploy cloud_run --project="$GOOGLE_CLOUD_PROJECT" --region=us-central1 --with_ui cloudguardia
terraform -chdir=terraform init && terraform -chdir=terraform plan -var="project_id=$GOOGLE_CLOUD_PROJECT" -var="container_image=gcr.io/$GOOGLE_CLOUD_PROJECT/cloudguardia:latest"
```

## 5-Pillar AgentOps Architecture

| Pillar | Implementation |
| :--- | :--- |
| **1. Tool & Interface Design** | Verb-noun tools (`scan_psc_service_attachments`, `generate_zero_downtime_terraform_plan`, `submit_governed_remediation_pull_request`), Google-style docstrings, strict `Pydantic` (`extra="forbid"`) schemas, and `GuidedErrorResponse` (`recovery_instructions`) in `cloudguardia/tools.py`. |
| **2. Context & Memory** | Constitutional prompt + `SqliteSessionService` + `EventsCompactionConfig` & `ContextCacheConfig` in `cloudguardia/agent.py`; persistent SQLite/Firestore `AdrMemoryStore` with non-blocking `asyncio.create_task` consolidation in `cloudguardia/tools.py`. |
| **3. Orchestration & Logic** | Coordinator `LlmAgent` + `SequentialAgent` pipeline routing discovery to `gemini-3-flash-preview` and HCL state migration (`moved` blocks) to `gemini-3.1-pro-preview`; `AgentOpsPlugin` guardrails + `FunctionTool(..., require_confirmation=...)` HITL gate. |
| **4. Observability & Tracing** | Structured `JsonAuditFormatter` logging (`INTENT` and `OUTCOME` phases, zero `print()`), OpenTelemetry `TracerProvider` spans, and regex + Google Cloud DLP PII scrubbing in `cloudguardia/plugin.py`. |
| **5. Infrastructure & CI/CD** | Golden dataset (`evals/golden_dataset.json`) + `tests/test_agent.py`, least-privilege Cloud Run/Firestore/Secret Manager/DLP Terraform (`terraform/main.tf`), and Cloud Secret Manager resolution (`resolve_secret`). |
