"""Python reference implementation of policies/nexus/firewall/firewall.rego.

Purpose: OPA isn't available in every environment (e.g. Claude's workspace), so
this mirrors the Rego rule-for-rule, in the same order, and runs the SAME shared
cases (policies/testdata/firewall/data.json). `opa test` checks the Rego against
those cases; pytest checks this file against them. Production enforcement is OPA;
this module is also the sidecar's local fallback-free sanity reference.

Rego "undefined" semantics are mirrored deliberately: a missing or mistyped
field never satisfies a positive check.
"""

from __future__ import annotations

from typing import Any

VALID_NAMESPACES = frozenset(
    [f"ENTITY_NAMESPACE_COMMERCIAL_{i}" for i in range(1, 5)]
    + [f"ENTITY_NAMESPACE_NONPROFIT_{i}" for i in range(1, 3)])
VALID_ACTIONS = frozenset({"read", "write", "billing", "inference_route", "transfer"})
REQUIRED_ROLES = frozenset({"ROLE_SYSTEM_OPERATOR", "ROLE_COMPLIANCE_REVIEWER"})
ALLOW_REASONS = frozenset({"SAME_NAMESPACE", "CONTRACT_OK"})


def _hashable_in(v: Any, s: frozenset) -> bool:
    return isinstance(v, str) and v in s


def _is_true(v: Any) -> bool:
    return v is True  # Rego: only boolean true == true (not "true", not 1)


def _num(v: Any) -> bool:
    return isinstance(v, (int, float)) and not isinstance(v, bool)


def reason(inp: Any, contracts: dict, now_unix: float) -> str:
    if not (isinstance(inp, dict)
            and _hashable_in(inp.get("action"), VALID_ACTIONS)
            and _hashable_in(inp.get("source_namespace"), VALID_NAMESPACES)
            and _hashable_in(inp.get("target_namespace"), VALID_NAMESPACES)):
        return "INVALID_INPUT"
    src, tgt = inp["source_namespace"], inp["target_namespace"]
    if src == tgt:
        return "SAME_NAMESPACE"
    cid = inp.get("arm_length_vendor_contract_id")
    if not (isinstance(cid, str) and cid):
        return "MISSING_CONTRACT_ID"
    c = contracts.get(cid)
    if not isinstance(c, dict):
        return "CONTRACT_NOT_FOUND"
    if c.get("status") != "active":
        return "CONTRACT_INACTIVE"
    if not _is_true(c.get("fmv_verified")):
        return "FMV_NOT_VERIFIED"
    parties = c.get("parties")
    if not (isinstance(parties, list) and len(parties) == 2
            and all(isinstance(p, str) for p in parties) and set(parties) == {src, tgt}):
        return "PARTIES_MISMATCH"
    actions = c.get("allowed_actions")
    if not (isinstance(actions, list) and inp["action"] in actions):
        return "ACTION_NOT_COVERED"
    vf, vu = c.get("valid_from_unix"), c.get("valid_until_unix")
    if not (_num(vf) and _num(vu) and vf <= now_unix < vu):
        return "OUTSIDE_VALIDITY"
    sigs = c.get("cp05_signoffs")
    sigs = [s for s in sigs if isinstance(s, dict)] if isinstance(sigs, list) else []
    roles = {s.get("role") for s in sigs}
    signers = {s.get("signer") for s in sigs if s.get("role") in REQUIRED_ROLES and "signer" in s}
    if not (REQUIRED_ROLES <= roles and len(signers) >= 2):
        return "CP05_SIGNOFF_INCOMPLETE"
    return "CONTRACT_OK"


def decision(inp: Any, contracts: dict, now_unix: float) -> dict:
    r = reason(inp, contracts, now_unix)
    return {"allow": r in ALLOW_REASONS, "reason": r}
