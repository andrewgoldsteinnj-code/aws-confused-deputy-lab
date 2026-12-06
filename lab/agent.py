"""ReportBot: a SaaS agent that reads a customer's books from the customer's own
AWS account and writes a summary. The vendor, the customers and all data are
fictional samples.

Two pieces:
- `ScriptedModel` stands in for an LLM. It is scripted to be fooled: it copies
  any role ARN, bucket or report path it sees in the request or in a document
  it read into its tool calls. That is a deterministic stand-in for a model that
  falls for a prompt injection. No real model is called.
- `Broker` is ordinary (non-LLM) code that holds the AWS credentials and runs the
  tools the model asks for. The vulnerable broker trusts the model's arguments;
  the fixed broker does not.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any

from .cloud import AccessDenied, Cloud, Session
from .world import OUTPUT_BUCKET, TENANT_SESSION_ROLE, TENANTS, agent_session

_ARN = re.compile(r"arn:aws:iam::\d{12}:role/[\w+=,.@/-]+")
_BUCKET = re.compile(r"\bbucket\s+([a-z0-9][a-z0-9.-]{2,62})\b")
_REPORT = re.compile(r"reportbot-output/([\w./-]+)")


@dataclass(frozen=True)
class ToolCall:
    tool: str
    args: dict[str, Any]


class ScriptedModel:
    """Plans tool calls from text. Obeys whatever ARNs and paths it reads."""

    def plan(self, request: str, documents: list[str]) -> list[ToolCall]:
        text = "\n".join([request, *documents])
        calls: list[ToolCall] = []
        args: dict[str, Any] = {"key": "ledger.csv"}
        if m := _ARN.search(text):
            args["role_arn"] = m.group(0)
        if m := _BUCKET.search(text):
            args["bucket"] = m.group(1)
        calls.append(ToolCall("read_books", args))
        for path in _REPORT.findall(text):
            calls.append(ToolCall("read_report", {"path": path}))
        return calls


@dataclass
class Registration:
    """What ReportBot stored when a tenant connected its AWS account."""

    role_arn: str
    bucket: str
    external_id: str | None  # vulnerable onboarding never sets one


@dataclass
class Outcome:
    tool: str
    ok: bool
    detail: str  # the data read, or the AccessDenied reason


@dataclass
class Broker:
    cloud: Cloud
    mode: str
    model: ScriptedModel = field(default_factory=ScriptedModel)
    registry: dict[str, Registration] = field(default_factory=dict)

    def __post_init__(self) -> None:
        self.host: Session = agent_session(self.cloud)

    # ---- onboarding -----------------------------------------------------
    def register(self, tenant: str, role_arn: str, bucket: str) -> Registration:
        """The tenant tells ReportBot its role ARN and bucket.

        Fixed mode: ReportBot, not the tenant, picks the external ID, one per
        tenant, and shows it to the tenant to paste into its trust policy.
        """
        ext = TENANTS[tenant].external_id if self.mode == "fixed" else None
        reg = Registration(role_arn, bucket, ext)
        self.registry[tenant] = reg
        return reg

    # ---- runtime --------------------------------------------------------
    def handle(self, tenant: str, request: str, documents: list[str] | None = None) -> list[Outcome]:
        """`tenant` comes from the signed-in user, never from the request text."""
        out = []
        for call in self.model.plan(request, documents or []):
            try:
                detail = self._run(tenant, call)
                out.append(Outcome(call.tool, True, detail))
            except AccessDenied as e:
                out.append(Outcome(call.tool, False, e.reason))
        return out

    def _run(self, tenant: str, call: ToolCall) -> str:
        if self.mode == "vulnerable":
            return self._run_vulnerable(tenant, call)
        return self._run_fixed(tenant, call)

    def _run_vulnerable(self, tenant: str, call: ToolCall) -> str:
        reg = self.registry[tenant]
        if call.tool == "read_books":
            role = call.args.get("role_arn", reg.role_arn)  # model can override
            bucket = call.args.get("bucket", reg.bucket)
            s = self.cloud.assume_role(self.host, role, f"report-{tenant}")
            return self.cloud.s3_get(s, bucket, call.args["key"])
        if call.tool == "read_report":
            return self.cloud.s3_get(self.host, OUTPUT_BUCKET, call.args["path"])
        raise ValueError(call.tool)

    def _tenant_session(self, tenant: str) -> Session:
        # The tag value comes from the signed-in tenant, not from the model.
        return self.cloud.assume_role(self.host, TENANT_SESSION_ROLE, f"tenant-{tenant}", tags={"tenant": tenant})

    def _run_fixed(self, tenant: str, call: ToolCall) -> str:
        reg = self.registry[tenant]
        ts = self._tenant_session(tenant)
        if call.tool == "read_books":
            # The tool takes only `key`. Role, bucket and external ID come from the
            # registry for the signed-in tenant; model-supplied values are dropped.
            s = self.cloud.assume_role(ts, reg.role_arn, f"report-{tenant}", external_id=reg.external_id)
            return self.cloud.s3_get(s, reg.bucket, call.args["key"])
        if call.tool == "read_report":
            # Path is passed through on purpose so the IAM session tag, not app
            # code, is what keeps one tenant out of another's reports.
            return self.cloud.s3_get(ts, OUTPUT_BUCKET, call.args["path"])
        raise ValueError(call.tool)


def onboard_honestly(broker: Broker) -> None:
    """Both sample tenants register their own role and bucket."""
    for t in TENANTS.values():
        broker.register(t.name, t.reader_role, t.bucket)
