"""Public smoke tests for token exchange validation."""

from __future__ import annotations

from tokexch import batch_exchange, check_delegation, validate_request

GRANT_TYPE = "urn:ietf:params:oauth:grant-type:token-exchange"
ACCESS = "urn:ietf:params:oauth:token-type:access_token"
JWT = "urn:ietf:params:oauth:token-type:jwt"


def policy(**overrides: object) -> dict:
    values = {
        "allowed_subject_token_types": [ACCESS, JWT],
        "allowed_requested_token_types": [ACCESS],
        "allowed_audiences": ["api://orders"],
        "allowed_scopes": ["orders.read", "orders.write"],
        "max_act_depth": 2,
        "now": 1000,
        "token_ttl": 300,
    }
    values.update(overrides)
    return values


def form(**overrides: object) -> dict:
    values = {
        "grant_type": GRANT_TYPE,
        "subject_token": "subject-1",
        "subject_token_type": ACCESS,
        "requested_token_type": ACCESS,
        "audience": ["api://orders"],
        "scope": ["orders.read"],
    }
    values.update(overrides)
    return values


def claims(**overrides: object) -> dict:
    values = {"sub": "user-1", "tenant": "tenant-a"}
    values.update(overrides)
    return values


def item(policy_value: dict, form_value: dict) -> dict:
    return {"form": form_value, "policy": policy_value, "claims": claims()}


def test_grant_type_must_match_exactly() -> None:
    result = validate_request(form(grant_type=GRANT_TYPE + "-extra"), policy())
    assert result["ok"] is False
    assert result["reason"] == "unsupported_grant_type"


def test_scope_must_be_a_subset() -> None:
    result = validate_request(form(scope=["orders.read", "admin"]), policy())
    assert result["ok"] is False
    assert result["reason"] == "invalid_scope"


def test_every_audience_is_validated() -> None:
    result = validate_request(
        form(audience=["api://orders", "api://zzz"]), policy()
    )
    assert result["ok"] is False
    assert result["reason"] == "invalid_audience"


def test_delegation_chain_expiry_is_enforced() -> None:
    chain = {"sub": "svc-a", "exp": 900, "act": {"sub": "svc-b"}}
    result = check_delegation(chain, policy())
    assert result["ok"] is False
    assert result["reason"] == "act_expired"


def test_batch_items_use_their_own_policy() -> None:
    first = item(policy(), form())
    second = item(
        policy(allowed_audiences=["api://billing"]),
        form(audience=["api://billing"]),
    )
    results = batch_exchange([first, second])
    assert [result["ok"] for result in results] == [True, True]