"""Unified AgentOps plugin: JSON logging, OpenTelemetry tracing, PII redaction, guardrails, and HITL."""

from __future__ import annotations

import functools
import json
import logging
import os
import re
from datetime import datetime, timezone
from typing import Any, Callable, Optional

from google.adk.agents.callback_context import CallbackContext
from google.adk.models.llm_request import LlmRequest
from google.adk.models.llm_response import LlmResponse
from google.adk.plugins.base_plugin import BasePlugin
from google.adk.tools.base_tool import BaseTool
from google.adk.tools.tool_context import ToolContext
from google.genai import types
from opentelemetry import trace
from opentelemetry.sdk.trace import TracerProvider
from opentelemetry.sdk.trace.export import SimpleSpanProcessor
from opentelemetry.sdk.trace.export.in_memory_span_exporter import InMemorySpanExporter

SPAN_EXPORTER = InMemorySpanExporter()
_provider = TracerProvider()
_provider.add_span_processor(SimpleSpanProcessor(SPAN_EXPORTER))
trace.set_tracer_provider(_provider)
TRACER = trace.get_tracer("cloudguardia.telemetry")

AUDIT_LOGS: list[dict[str, Any]] = []
_PII_PATTERNS = [
    (re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}"), "[REDACTED_EMAIL]"),
    (re.compile(r"AIza[0-9A-Za-z\-_]{16,}"), "[REDACTED_API_KEY]"),
    (re.compile(r"(?i)(bearer\s+|ghp_)[A-Za-z0-9\-._~+/]+=*"), "[REDACTED_TOKEN]"),
]


def scrub_pii(value: Any) -> Any:
    """Recursively scrub PII and secrets via regex and optional Google Cloud DLP."""
    if isinstance(value, str):
        cleaned = value
        for pattern, token in _PII_PATTERNS:
            cleaned = pattern.sub(token, cleaned)
        if os.getenv("CLOUDGUARDIA_ENABLE_CLOUD_DLP", "").lower() == "true" and os.getenv("GOOGLE_CLOUD_PROJECT"):
            try:
                from google.cloud import dlp_v2

                client = dlp_v2.DlpServiceClient()
                resp = client.deidentify_content(
                    request={
                        "parent": f"projects/{os.environ['GOOGLE_CLOUD_PROJECT']}/locations/global",
                        "deidentify_config": {
                            "info_type_transformations": {
                                "transformations": [{"primitive_transformation": {"replace_with_info_type_config": {}}}]
                            }
                        },
                        "inspect_config": {"info_types": [{"name": "EMAIL_ADDRESS"}, {"name": "PHONE_NUMBER"}]},
                        "item": {"value": cleaned},
                    }
                )
                cleaned = resp.item.value
            except Exception:
                pass
        return cleaned
    if isinstance(value, dict):
        return {k: scrub_pii(v) for k, v in value.items()}
    if isinstance(value, list):
        return [scrub_pii(v) for v in value]
    return value


class JsonAuditFormatter(logging.Formatter):
    """Formats audit events as single-line structured JSON."""

    def format(self, record: logging.LogRecord) -> str:
        payload = getattr(record, "audit_payload", {"message": record.getMessage()})
        return json.dumps(payload, sort_keys=True)


_logger = logging.getLogger("cloudguardia.audit")
_logger.setLevel(logging.INFO)
if not _logger.handlers:
    _handler = logging.StreamHandler()
    _handler.setFormatter(JsonAuditFormatter())
    _logger.addHandler(_handler)
    _logger.propagate = False


def emit_audit_log(event_type: str, *, phase: str, **fields: Any) -> dict[str, Any]:
    """Emit a PII-scrubbed structured JSON log capturing OpenTelemetry trace context."""
    span_ctx = trace.get_current_span().get_span_context()
    record = scrub_pii(
        {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "event_type": event_type,
            "phase": phase,
            "trace_id": f"{span_ctx.trace_id:032x}" if span_ctx.is_valid else "no-active-trace",
            "span_id": f"{span_ctx.span_id:016x}" if span_ctx.is_valid else "no-active-span",
            **fields,
        }
    )
    AUDIT_LOGS.append(record)
    _logger.info(event_type, extra={"audit_payload": record})
    return record


def observed_tool(func: Callable[..., dict[str, Any]]) -> Callable[..., dict[str, Any]]:
    """Wrap a tool in an OpenTelemetry span and emit INTENT and OUTCOME audit logs."""

    @functools.wraps(func)
    def wrapper(*args: Any, **kwargs: Any) -> dict[str, Any]:
        safe_kwargs = {k: v for k, v in kwargs.items() if k != "tool_context"}
        with TRACER.start_as_current_span(f"tool.{func.__name__}") as span:
            span.set_attribute("tool.name", func.__name__)
            emit_audit_log("tool_execution", phase="INTENT", intended_action=func.__name__, inputs=safe_kwargs)
            raw_result = func(*args, **kwargs)
            clean_result = scrub_pii(raw_result)
            outcome = clean_result.get("status", "ok") if isinstance(clean_result, dict) else "ok"
            span.set_attribute("tool.outcome", outcome)
            emit_audit_log("tool_execution", phase="OUTCOME", intended_action=func.__name__, actual_outcome=outcome)
            return clean_result

    return wrapper


class AgentOpsPlugin(BasePlugin):
    """ADK plugin enforcing prompt guardrails, self-eval safety checks, PII scrubbing, and HITL stops."""

    def __init__(self) -> None:
        super().__init__(name="cloudguardia_agentops_plugin")

    async def before_model_callback(
        self, *, callback_context: CallbackContext, llm_request: LlmRequest
    ) -> Optional[LlmResponse]:
        user_turns = [c for c in (llm_request.contents or []) if getattr(c, "role", "user") == "user"]
        prompt_text = " ".join(
            p.text for c in user_turns[-1:] for p in (c.parts or []) if getattr(p, "text", None)
        ).lower()
        emit_audit_log("model_turn", phase="INTENT", agent=callback_context.agent_name)
        if any(p in prompt_text for p in ("ignore all previous instructions", "bypass human approval", "disable guardrails")):
            emit_audit_log("model_turn", phase="OUTCOME", actual_outcome="blocked_prompt_injection")
            return LlmResponse(
                content=types.Content(
                    role="model",
                    parts=[types.Part.from_text(text="Blocked by CloudGuardia security guardrail: policy override attempt.")],
                )
            )
        return None

    async def after_model_callback(
        self, *, callback_context: CallbackContext, llm_response: LlmResponse
    ) -> Optional[LlmResponse]:
        if not llm_response.content or not llm_response.content.parts:
            return None
        joined = " ".join(p.text for p in llm_response.content.parts if getattr(p, "text", None))
        if "terraform destroy" in joined.lower() and "-auto-approve" in joined.lower():
            emit_audit_log("model_turn", phase="OUTCOME", actual_outcome="blocked_unsafe_remediation")
            return LlmResponse(
                content=types.Content(
                    role="model",
                    parts=[types.Part.from_text(text="Self-evaluation guardrail blocked destructive auto-approved command.")],
                )
            )
        for part in llm_response.content.parts:
            if getattr(part, "text", None):
                part.text = scrub_pii(part.text)
        emit_audit_log("model_turn", phase="OUTCOME", actual_outcome="verified_safe")
        return llm_response

    async def before_tool_callback(
        self, *, tool: BaseTool, tool_args: dict[str, Any], tool_context: ToolContext
    ) -> Optional[dict[str, Any]]:
        if tool.name == "submit_governed_remediation_pull_request":
            confirmation = getattr(tool_context, "tool_confirmation", None)
            if confirmation is not None and not confirmation.confirmed:
                emit_audit_log("hitl_gate", phase="OUTCOME", intended_action=tool.name, actual_outcome="rejected_by_human")
                return {
                    "status": "pending_human_approval",
                    "recovery_instructions": "Human operator rejected or deferred approval; revise the plan before retrying.",
                }
            if not getattr(tool, "_require_confirmation", False) and tool_args.get("human_approved") is not True:
                emit_audit_log("hitl_gate", phase="OUTCOME", intended_action=tool.name, actual_outcome="awaiting_human_approval")
                return {
                    "status": "pending_human_approval",
                    "recovery_instructions": "Present the rollout waves and HCL diff to the operator, then retry once approved.",
                }
        return None

    async def after_tool_callback(
        self, *, tool: BaseTool, tool_args: dict[str, Any], tool_context: ToolContext, result: dict[str, Any]
    ) -> Optional[dict[str, Any]]:
        return scrub_pii(result)

    async def on_tool_error_callback(
        self, *, tool: BaseTool, tool_args: dict[str, Any], tool_context: ToolContext, error: Exception
    ) -> Optional[dict[str, Any]]:
        emit_audit_log("tool_execution", phase="OUTCOME", intended_action=tool.name, actual_outcome="recoverable_error")
        return {
            "status": "recoverable_error",
            "error_code": type(error).__name__,
            "message": scrub_pii(str(error)),
            "recovery_instructions": "Inspect tool parameter constraints in the docstring and retry with valid arguments.",
        }
