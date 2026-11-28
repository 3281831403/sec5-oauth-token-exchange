"""RFC 8693 token exchange request validation and subject mapping helpers.

Every decision is a pure function of the arguments: no clock, no network and
no ambient state.  The evaluation instant used for delegation expiry is
supplied by the policy as an integer epoch second.
"""

from __future__ import annotations

import hashlib
import json
from typing import Any, Dict, List, Mapping, Optional, Sequence, Tuple

GRANT_TYPE = "urn:ietf:params:oauth:grant-type:token-exchange"
ACCESS_TOKEN_TYPE = "urn:ietf:params:oauth:token-type:access_token"
DEFAULT_REQUESTED_TOKEN_TYPE = ACCESS_TOKEN_TYPE
DEFAULT_MAX_ACT_DEPTH = 2

_SINGLE_FIELDS = (
    "grant_type",
    "subject_token",
    "subject_token_type",
    "requested_token_type",
    "actor_token",
    "actor_token_type",
    "tenant",
)


def _as_mapping(value: Any, label: str) -> Dict[str, Any]:
    if not isinstance(value, Mapping):
        raise ValueError(f"{label} must be a mapping")
    return dict(value)


def _single(form: Mapping[str, Any], name: str, required: bool = False) -> Optional[str]:
    if name not in form:
        if required:
            raise ValueError(f"{name} is required")
        return None
    value = form[name]
    if isinstance(value, (list, tuple)):
        if len(value) != 1:
            raise ValueError(f"{name} must be single valued")
        value = value[0]
    if not isinstance(value, str) or not value:
        raise ValueError(f"{name} must be a non-empty string")
    return value


def _multi(form: Mapping[str, Any], name: str) -> List[str]:
    if name not in form:
        return []
    value = form[name]
    chunks: List[str] = []
    if isinstance(value, str):
        chunks = value.split()
    elif isinstance(value, (list, tuple)):
        for entry in value:
            if not isinstance(entry, str):
                raise ValueError(f"{name} must contain strings")
            chunks.extend(entry.split())
    else:
        raise ValueError(f"{name} must be a string or a sequence of strings")
    return sorted({chunk for chunk in chunks if chunk})


def _string_list(value: Any) -> List[str]:
    if value is None:
        return []
    if not isinstance(value, (list, tuple)):
        raise ValueError("policy entry must be a sequence")
    out: List[str] = []
    for item in value:
        if not isinstance(item, str) or not item:
            raise ValueError("policy entries must be non-empty strings")
        out.append(item)
    return out


def _fail(result: Mapping[str, Any], reason: str) -> Dict[str, Any]:
    out = dict(result)
    out["ok"] = False
    out["reason"] = reason
    return out


def parse_exchange(form: Mapping[str, Any]) -> Dict[str, Any]:
    """Parse and canonicalize an exchange request form."""
    source = _as_mapping(form, "form")
    request: Dict[str, Any] = {}
    for name in _SINGLE_FIELDS:
        request[name] = _single(source, name)
    request["subject_token"] = _single(source, "subject_token", required=True)
    if request["requested_token_type"] is None:
        request["requested_token_type"] = "access_token"
    if request["actor_token"] is not None and request["actor_token_type"] is None:
        request["actor_token_type"] = ACCESS_TOKEN_TYPE
    request["audience"] = _multi(source, "audience")
    request["scope"] = _multi(source, "scope")
    return request


def validate_request(form: Mapping[str, Any], policy: Mapping[str, Any]) -> Dict[str, Any]:
    """Validate the exchange request against the server policy."""
    base = {
        "ok": False,
        "reason": "",
        "grant_type": None,
        "subject_token_type": None,
        "requested_token_type": None,
        "audience": [],
        "scope": [],
    }
    try:
        request = parse_exchange(form)
        settings = _as_mapping(policy, "policy")
        allowed_subject = _string_list(settings.get("allowed_subject_token_types"))
        allowed_requested = _string_list(settings.get("allowed_requested_token_types"))
        allowed_audiences = set(_string_list(settings.get("allowed_audiences")))
        allowed_scopes = set(_string_list(settings.get("allowed_scopes")))
    except (TypeError, ValueError):
        return _fail(base, "malformed_request")
    expected_grant = settings.get("grant_type", GRANT_TYPE)
    if not str(request["grant_type"]).startswith(str(expected_grant)):
        return _fail(base, "unsupported_grant_type")
    if request["subject_token_type"].lower() not in {item.lower() for item in allowed_subject}:
        return _fail(base, "unsupported_subject_token_type")
    if request["requested_token_type"] not in allowed_requested:
        return _fail(base, "unsupported_requested_token_type")
    if not request["audience"]:
        return _fail(base, "invalid_audience")
    if request["audience"][0] not in allowed_audiences:
        return _fail(base, "invalid_audience")
    if request["scope"] and not (set(request["scope"]) & allowed_scopes):
        return _fail(base, "invalid_scope")
    return {
        "ok": True,
        "reason": "ok",
        "grant_type": request["grant_type"],
        "subject_token_type": request["subject_token_type"],
        "requested_token_type": request["requested_token_type"],
        "audience": list(request["audience"]),
        "scope": list(request["scope"]),
    }


def check_delegation(
    chain: Any, policy: Optional[Mapping[str, Any]] = None
) -> Dict[str, Any]:
    """Validate one delegation chain and return its depth."""
    base = {"ok": False, "reason": "", "depth": 0, "actor": None}
    settings: Dict[str, Any] = {}
    if policy is not None:
        try:
            settings = _as_mapping(policy, "policy")
        except ValueError:
            return _fail(base, "malformed_actor_chain")
    max_depth = settings.get("max_act_depth", DEFAULT_MAX_ACT_DEPTH)
    if not isinstance(max_depth, int) or isinstance(max_depth, bool) or max_depth < 0:
        return _fail(base, "malformed_actor_chain")
    now = settings.get("now")
    node = chain
    depth = 0
    actor: Optional[str] = None
    seen = set()
    while node is not None:
        if not isinstance(node, Mapping):
            return _fail(base, "malformed_actor_chain")
        subject = node.get("sub")
        if not isinstance(subject, str) or not subject:
            return _fail(base, "malformed_actor_chain")
        depth += 1
        if subject in seen:
            return _fail(base, "act_cycle")
        seen.add(subject)
        if actor is None:
            actor = subject
        node = node.get("act")
    if depth == 0:
        return _fail(base, "malformed_actor_chain")
    return {"ok": True, "reason": "ok", "depth": depth, "actor": actor}


def map_subject(claims: Mapping[str, Any], policy: Mapping[str, Any]) -> Dict[str, Any]:
    """Map token claims to local subject, actor and tenant."""
    base = {
        "ok": False,
        "reason": "",
        "subject": None,
        "actor": None,
        "tenant": None,
        "act_depth": 0,
    }
    if not isinstance(claims, Mapping):
        return _fail(base, "malformed_claims")
    subject = claims.get("sub")
    if not isinstance(subject, str) or not subject:
        return _fail(base, "missing_subject")
    tenant = claims.get("tenant")
    if not isinstance(tenant, str) or not tenant:
        return _fail(base, "missing_tenant")
    requested_tenant = claims.get("requested_tenant")
    if requested_tenant is not None:
        tenant = requested_tenant
    act = claims.get("act")
    if act is None:
        return {
            "ok": True,
            "reason": "ok",
            "subject": subject,
            "actor": None,
            "tenant": tenant,
            "act_depth": 0,
        }
    actor = None
    depth = 0
    node = act
    while node is not None:
        if not isinstance(node, Mapping):
            return _fail(base, "malformed_actor_chain")
        actor_subject = node.get("sub")
        if not isinstance(actor_subject, str) or not actor_subject:
            return _fail(base, "malformed_actor_chain")
        if actor is None:
            actor = actor_subject
        depth += 1
        node = node.get("act")
    return {
        "ok": True,
        "reason": "ok",
        "subject": subject,
        "actor": actor,
        "tenant": tenant,
        "act_depth": depth,
    }


def issue_result(
    claims: Mapping[str, Any], policy: Mapping[str, Any], form: Mapping[str, Any]
) -> Dict[str, Any]:
    """Validate an exchange and issue a deterministic result token."""
    base = {
        "ok": False,
        "reason": "",
        "access_token": None,
        "issued_token_type": None,
        "scope": [],
        "audience": [],
        "tenant": None,
        "subject": None,
        "actor": None,
        "act_depth": 0,
        "expires_in": None,
    }
    validation = validate_request(form, policy)
    if not validation["ok"]:
        failed = _fail(base, validation["reason"])
        failed["subject"] = claims.get("sub") if isinstance(claims, Mapping) else None
        return failed
    mapping = map_subject(claims, policy)
    if not mapping["ok"]:
        return _fail(base, mapping["reason"])
    payload = {
        "act": mapping["actor"],
        "aud": list(validation["audience"]),
        "iss": "https://issuer.example",
        "scope": list(validation["scope"]),
        "sub": mapping["subject"],
        "tenant": mapping["tenant"],
        "token_type": validation["requested_token_type"],
    }
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
    token = hashlib.sha256(canonical.encode("utf-8")).hexdigest()
    ttl = policy.get("token_ttl", 300) if isinstance(policy, Mapping) else 300
    return {
        "ok": True,
        "reason": "ok",
        "access_token": token,
        "issued_token_type": validation["requested_token_type"],
        "scope": list(validation["scope"]),
        "audience": list(validation["audience"]),
        "tenant": mapping["tenant"],
        "subject": mapping["subject"],
        "actor": mapping["actor"],
        "act_depth": mapping["act_depth"],
        "expires_in": ttl,
    }


def _malformed_result() -> Dict[str, Any]:
    return {
        "ok": False,
        "reason": "malformed_item",
        "access_token": None,
        "issued_token_type": None,
        "scope": [],
        "audience": [],
        "tenant": None,
        "subject": None,
        "actor": None,
        "act_depth": 0,
        "expires_in": None,
    }


def batch_exchange(items: Sequence[Mapping[str, Any]]) -> List[Dict[str, Any]]:
    """Exchange several independent requests, one result per item."""
    if not isinstance(items, (list, tuple)):
        raise ValueError("items must be a sequence")
    results: List[Dict[str, Any]] = []
    shared: Dict[str, Any] = dict(items[0]["policy"]) if items else {}
    for item in items:
        if not isinstance(item, Mapping):
            results.append(_malformed_result())
            continue
        required = ("form", "policy", "claims")
        if any(key not in item for key in required):
            results.append(_malformed_result())
            continue
        for key, value in item["policy"].items():
            shared.setdefault(key, value)
        results.append(issue_result(item["claims"], shared, item["form"]))
    return results