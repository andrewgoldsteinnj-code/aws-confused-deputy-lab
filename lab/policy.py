"""A small IAM policy evaluator: the subset of AWS policy logic this lab needs.

This is a model of AWS behaviour, written from the public IAM docs. It is not
AWS. What it covers and what it leaves out is listed in README.md under
"Known limits".

Covered:
- Effect Allow / Deny, with explicit Deny beating Allow and implicit deny by default.
- Action and Resource with * and ? wildcards (actions match case-insensitively).
- Principal for trust policies: {"AWS": account root or role ARN}, {"Service": name}.
- Policy variables ${aws:PrincipalTag/<key>} and ${aws:PrincipalAccount} in Resource
  and in condition values. An unresolved variable makes that value not match.
- Condition operators: StringEquals, StringNotEquals, StringLike, StringNotLike,
  ArnEquals, ArnLike, Null, Bool. The IfExists suffix. The ForAllValues: and
  ForAnyValue: set prefixes for multivalued keys such as aws:TagKeys.
"""

from __future__ import annotations

import fnmatch
import re
from dataclasses import dataclass, field
from typing import Any, Iterable, Mapping

ALLOW = "Allow"
DENY = "Deny"

_VAR = re.compile(r"\$\{([^}]+)\}")


class Unresolved(Exception):
    """A policy variable had no value in the request context."""


@dataclass(frozen=True)
class Request:
    """One authorization question: may `principal` do `action` on `resource`?"""

    action: str
    resource: str
    principal: str = ""  # ARN of the caller, or a service name such as "bedrock.amazonaws.com"
    principal_type: str = "AWS"  # "AWS" or "Service"
    context: Mapping[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class Decision:
    effect: str  # "Allow", "ExplicitDeny" or "ImplicitDeny"
    matched: tuple[str, ...] = ()  # Sids (or statement indexes) that matched

    @property
    def allowed(self) -> bool:
        return self.effect == ALLOW


def _as_list(value: Any) -> list:
    if value is None:
        return []
    if isinstance(value, list):
        return value
    return [value]


def _wild(pattern: str, value: str, *, case: bool = True) -> bool:
    if not case:
        pattern, value = pattern.lower(), value.lower()
    # fnmatch treats [ ] as a set; IAM does not. Escape them.
    pattern = pattern.replace("[", "[[]")
    return fnmatch.fnmatchcase(value, pattern)


def substitute(text: str, ctx: Mapping[str, Any]) -> str:
    """Replace ${key} with its context value. Raises Unresolved if absent."""

    def repl(m: re.Match) -> str:
        key = m.group(1)
        if key in ("*", "?", "$"):  # IAM escape forms ${*} ${?} ${$}
            return key
        val = _lookup(ctx, key)
        if val is None or isinstance(val, list):
            raise Unresolved(key)
        return str(val)

    return _VAR.sub(repl, text)


def _lookup(ctx: Mapping[str, Any], key: str) -> Any:
    # Condition keys are case-insensitive; tag keys inside them are compared as given.
    if key in ctx:
        return ctx[key]
    low = key.lower()
    for k, v in ctx.items():
        if k.lower() == low:
            return v
    return None


def _match_any(patterns: Iterable[str], value: str, ctx, *, case: bool) -> bool:
    for p in patterns:
        try:
            p = substitute(p, ctx)
        except Unresolved:
            continue
        if _wild(p, value, case=case):
            return True
    return False


def _principal_matches(stmt_principal: Any, req: Request) -> bool:
    if stmt_principal == "*":
        return True
    if not isinstance(stmt_principal, Mapping):
        return False
    if req.principal_type == "Service":
        return req.principal in _as_list(stmt_principal.get("Service"))
    for p in _as_list(stmt_principal.get("AWS")):
        if p == "*":
            return True
        if re.fullmatch(r"\d{12}", p):
            p = f"arn:aws:iam::{p}:root"
        if p.endswith(":root"):
            account = p.split(":")[4]
            if _account_of(req.principal) == account:
                return True
        elif p == req.principal or p == req.context.get("aws:PrincipalArn"):
            return True
    return False


def _account_of(arn: str) -> str:
    parts = arn.split(":")
    return parts[4] if len(parts) > 4 else ""


# ---- conditions -------------------------------------------------------------

def _str_eq(policy_val: str, req_val: str) -> bool:
    return policy_val == req_val


def _str_like(policy_val: str, req_val: str) -> bool:
    return _wild(policy_val, req_val)


def _arn_like(policy_val: str, req_val: str) -> bool:
    # ArnLike compares each of the six colon-separated parts with wildcards.
    p_parts = policy_val.split(":", 5)
    r_parts = req_val.split(":", 5)
    if len(p_parts) != 6 or len(r_parts) != 6:
        return False
    return all(_wild(p, r) for p, r in zip(p_parts, r_parts))


_BASE_OPS = {
    "StringEquals": (_str_eq, False),
    "StringNotEquals": (_str_eq, True),
    "StringLike": (_str_like, False),
    "StringNotLike": (_str_like, True),
    "ArnEquals": (_arn_like, False),  # AWS treats ArnEquals like ArnLike
    "ArnLike": (_arn_like, False),
    "ArnNotEquals": (_arn_like, True),
    "ArnNotLike": (_arn_like, True),
}


def _condition_block_matches(conditions: Mapping[str, Any], ctx: Mapping[str, Any]) -> bool:
    """All operators must match (AND). Within one key, any listed value may match (OR)."""
    for op, keys in conditions.items():
        for key, values in keys.items():
            if not _one_condition(op, key, _as_list(values), ctx):
                return False
    return True


def _one_condition(op: str, key: str, values: list, ctx: Mapping[str, Any]) -> bool:
    set_mode = None
    if op.startswith("ForAllValues:"):
        set_mode, op = "all", op.split(":", 1)[1]
    elif op.startswith("ForAnyValue:"):
        set_mode, op = "any", op.split(":", 1)[1]

    if_exists = op.endswith("IfExists")
    if if_exists:
        op = op[: -len("IfExists")]

    req_val = _lookup(ctx, key)

    if op == "Null":
        want_null = str(values[0]).lower() == "true"
        return (req_val is None) == want_null

    if op == "Bool":
        if req_val is None:
            return if_exists
        return str(req_val).lower() in [str(v).lower() for v in values]

    if op not in _BASE_OPS:
        raise ValueError(f"condition operator not supported by this lab: {op}")
    fn, negated = _BASE_OPS[op]

    resolved = []
    for v in values:
        try:
            resolved.append(substitute(str(v), ctx))
        except Unresolved:
            continue  # an unresolved variable matches nothing

    if set_mode is not None:
        req_set = _as_list(req_val)
        if set_mode == "all":
            # AWS gotcha kept on purpose: ForAllValues is true when the key is absent.
            return all(any(fn(p, r) for p in resolved) for r in req_set)
        return any(any(fn(p, r) for p in resolved) for r in req_set)

    if req_val is None:
        # Missing key: positive operators fail, negated operators pass.
        return True if (if_exists or negated) else False

    hit = any(fn(p, str(req_val)) for p in resolved)
    return not hit if negated else hit


# ---- evaluation -------------------------------------------------------------

def _statement_matches(stmt: Mapping[str, Any], req: Request, *, check_resource: bool, check_principal: bool) -> bool:
    if not _match_any(_as_list(stmt.get("Action")), req.action, req.context, case=False):
        return False
    if check_resource:
        if not _match_any(_as_list(stmt.get("Resource")), req.resource, req.context, case=True):
            return False
    if check_principal:
        if not _principal_matches(stmt.get("Principal"), req):
            return False
    return _condition_block_matches(stmt.get("Condition", {}), req.context)


def evaluate(policies: Iterable[Mapping[str, Any]], req: Request, *, kind: str = "identity") -> Decision:
    """Evaluate identity policies (kind="identity") or one trust policy (kind="trust")."""
    if kind not in ("identity", "trust"):
        raise ValueError(kind)
    allows: list[str] = []
    denies: list[str] = []
    for doc in policies:
        for i, stmt in enumerate(_as_list(doc.get("Statement"))):
            ok = _statement_matches(
                stmt,
                req,
                check_resource=(kind == "identity"),
                check_principal=(kind == "trust"),
            )
            if not ok:
                continue
            sid = stmt.get("Sid", f"#{i}")
            (denies if stmt["Effect"] == DENY else allows).append(sid)
    if denies:
        return Decision("ExplicitDeny", tuple(denies))
    if allows:
        return Decision(ALLOW, tuple(allows))
    return Decision("ImplicitDeny")
