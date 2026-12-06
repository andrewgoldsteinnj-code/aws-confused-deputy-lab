"""A tiny in-memory stand-in for the AWS pieces this lab touches: IAM roles,
STS AssumeRole, S3 objects and a CloudTrail-style event log.

Nothing here talks to AWS. Account IDs and names are fictional samples.
"""

from __future__ import annotations

import itertools
from dataclasses import dataclass, field
from typing import Any, Mapping

from .policy import Request, evaluate


class AccessDenied(Exception):
    def __init__(self, action: str, resource: str, reason: str):
        super().__init__(f"AccessDenied: {action} on {resource} ({reason})")
        self.action = action
        self.resource = resource
        self.reason = reason


@dataclass
class Role:
    arn: str
    trust: Mapping[str, Any]
    policies: list[Mapping[str, Any]]

    @property
    def account(self) -> str:
        return self.arn.split(":")[4]


@dataclass(frozen=True)
class Session:
    """Credentials for one assumed-role session."""

    arn: str  # arn:aws:sts::<acct>:assumed-role/<path-less name>/<session>
    role_arn: str
    tags: Mapping[str, str] = field(default_factory=dict)

    @property
    def account(self) -> str:
        return self.arn.split(":")[4]


@dataclass(frozen=True)
class TrailEvent:
    """A trimmed CloudTrail record: enough to write a detection against."""

    event_id: int
    event_name: str
    caller: str
    target: str
    error: str | None
    request: Mapping[str, Any]


class Cloud:
    def __init__(self) -> None:
        self.roles: dict[str, Role] = {}
        self.objects: dict[tuple[str, str], str] = {}
        self.bucket_account: dict[str, str] = {}
        self.trail: list[TrailEvent] = []
        self._ids = itertools.count(1)

    # ---- setup ----------------------------------------------------------
    def add_role(self, arn: str, trust: Mapping[str, Any], policies: list[Mapping[str, Any]]) -> Role:
        role = Role(arn, trust, list(policies))
        self.roles[arn] = role
        return role

    def put_seed_object(self, account: str, bucket: str, key: str, body: str) -> None:
        self.bucket_account[bucket] = account
        self.objects[(bucket, key)] = body

    def session_for(self, role_arn: str, name: str = "workload", tags: Mapping[str, str] | None = None) -> Session:
        """Credentials a workload starts with (for example from an instance profile)."""
        return Session(_session_arn(role_arn, name), role_arn, dict(tags or {}))

    # ---- helpers --------------------------------------------------------
    def _context(self, session: Session) -> dict[str, Any]:
        ctx: dict[str, Any] = {
            "aws:PrincipalAccount": session.account,
            "aws:PrincipalArn": session.role_arn,
        }
        for k, v in session.tags.items():
            ctx[f"aws:PrincipalTag/{k}"] = v
        return ctx

    def _log(self, name: str, caller: str, target: str, error: str | None, request: Mapping[str, Any]) -> None:
        self.trail.append(TrailEvent(next(self._ids), name, caller, target, error, dict(request)))

    def _identity_check(self, session: Session, action: str, resource: str, extra: Mapping[str, Any] | None = None):
        role = self.roles[session.role_arn]
        ctx = self._context(session)
        ctx.update(extra or {})
        return evaluate(role.policies, Request(action, resource, session.arn, "AWS", ctx))

    # ---- STS ------------------------------------------------------------
    def assume_role(
        self,
        session: Session,
        role_arn: str,
        session_name: str,
        *,
        external_id: str | None = None,
        tags: Mapping[str, str] | None = None,
    ) -> Session:
        tags = dict(tags or {})
        params: dict[str, Any] = {"roleArn": role_arn, "roleSessionName": session_name}
        if external_id is not None:
            params["externalId"] = external_id
        if tags:
            params["tags"] = dict(tags)

        def deny(reason: str):
            self._log("AssumeRole", session.arn, role_arn, "AccessDenied", params)
            return AccessDenied("sts:AssumeRole", role_arn, reason)

        target = self.roles.get(role_arn)
        if target is None:
            raise deny("no such role")

        ctx = self._context(session)
        if external_id is not None:
            ctx["sts:ExternalId"] = external_id
        if tags:
            ctx["aws:TagKeys"] = list(tags)
            for k, v in tags.items():
                ctx[f"aws:RequestTag/{k}"] = v

        actions = ["sts:AssumeRole"] + (["sts:TagSession"] if tags else [])
        for action in actions:
            # Caller side: its own identity policy must allow the call.
            if not evaluate(self.roles[session.role_arn].policies, Request(action, role_arn, session.arn, "AWS", ctx)).allowed:
                raise deny(f"caller identity policy does not allow {action}")
            # Target side: the trust policy must allow this principal.
            if not evaluate([target.trust], Request(action, role_arn, session.arn, "AWS", ctx), kind="trust").allowed:
                raise deny(f"trust policy does not allow {action}")

        self._log("AssumeRole", session.arn, role_arn, None, params)
        return Session(_session_arn(role_arn, session_name), role_arn, tags)

    def service_assume_role(self, service: str, role_arn: str, *, source_account: str, source_arn: str) -> Session:
        """An AWS service (for example Bedrock) assumes a service role on behalf of a resource.

        The service supplies aws:SourceAccount and aws:SourceArn: the account and
        resource it is acting for. Only the trust policy decides.
        """
        params = {"roleArn": role_arn, "sourceAccount": source_account, "sourceArn": source_arn}
        target = self.roles.get(role_arn)
        ctx = {"aws:SourceAccount": source_account, "aws:SourceArn": source_arn}
        if target is None or not evaluate(
            [target.trust], Request("sts:AssumeRole", role_arn, service, "Service", ctx), kind="trust"
        ).allowed:
            self._log("AssumeRole", service, role_arn, "AccessDenied", params)
            raise AccessDenied("sts:AssumeRole", role_arn, "trust policy does not allow this service call")
        self._log("AssumeRole", service, role_arn, None, params)
        return Session(_session_arn(role_arn, "service"), role_arn, {})

    # ---- S3 -------------------------------------------------------------
    def s3_get(self, session: Session, bucket: str, key: str) -> str:
        return self._s3(session, "s3:GetObject", bucket, key)

    def s3_put(self, session: Session, bucket: str, key: str, body: str) -> None:
        self._s3(session, "s3:PutObject", bucket, key, body)

    def _s3(self, session: Session, action: str, bucket: str, key: str, body: str | None = None) -> str:
        resource = f"arn:aws:s3:::{bucket}/{key}"
        params = {"bucketName": bucket, "key": key}
        owner = self.bucket_account.get(bucket)
        reason = None
        if owner is None:
            reason = "no such bucket"
        elif owner != session.account:
            # This lab has no bucket policies, so cross-account S3 access is never granted.
            reason = "bucket is in another account and has no bucket policy"
        elif not self._identity_check(session, action, resource).allowed:
            reason = "identity policy does not allow it"
        if reason:
            self._log(action.split(":")[1], session.arn, resource, "AccessDenied", params)
            raise AccessDenied(action, resource, reason)
        self._log(action.split(":")[1], session.arn, resource, None, params)
        if body is not None:
            self.objects[(bucket, key)] = body
            return body
        try:
            return self.objects[(bucket, key)]
        except KeyError:
            raise AccessDenied(action, resource, "no such key") from None


def _session_arn(role_arn: str, session_name: str) -> str:
    account = role_arn.split(":")[4]
    name = role_arn.rsplit("/", 1)[-1]
    return f"arn:aws:sts::{account}:assumed-role/{name}/{session_name}"
