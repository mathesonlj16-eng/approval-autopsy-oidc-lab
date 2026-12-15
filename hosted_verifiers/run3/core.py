"""Approval Autopsy: synthetic approval-to-execution binding experiments.

No shell execution, cloud calls, or production credentials are used. The baseline
and guard are deliberately small, specified models, NOT implementations of Caper
or an audited authorization product.
"""
from __future__ import annotations

import copy
import hashlib
import hmac
import json
import secrets
from collections import deque
from dataclasses import dataclass
from typing import Any


def canonical(data: Any) -> bytes:
    return json.dumps(data, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("ascii")


def digest(message: str) -> str:
    return "sha256:" + hashlib.sha256(message.encode()).hexdigest()


SAFE_DIGEST = digest("sandbox-artifact-v1")
CHANGED_DIGEST = digest("sandbox-artifact-v2")
TAG = "local.registry/example:stable"


def initial_world() -> dict:
    return {
        "request": {
            "principal": "release-agent",
            "session": "synthetic-session-001",
            "tool": "deploy",
            "service": "example-api",
            "environment": "fictional-staging",
            "source_commit": "a" * 40,
            "image_reference": TAG,
        },
        "registry": {TAG: SAFE_DIGEST},
        "policy_revision": 1,
        "required_approvers": ["alice", "bob"],
        "active_approvers": {"alice": True, "bob": True, "carol": True},
        "notes": "original sandbox note",
        "audit_events": [],
    }


def derive_manifest(world: dict) -> dict:
    return {
        "image_digest": world["registry"][world["request"]["image_reference"]],
        "policy_revision": world["policy_revision"],
    }


def issue_approval(world: dict, secret: bytes, mode: str = "baseline") -> dict:
    if mode not in ("baseline", "guard"):
        raise ValueError("invalid mode")
    payload = {
        "request": copy.deepcopy(world["request"]),
        "approved_by": ["alice", "bob"],
        "binding": mode,
    }
    if mode == "guard":
        payload["manifest"] = derive_manifest(world)
    return {"payload": payload, "signature": hmac.new(secret, canonical(payload), hashlib.sha256).hexdigest()}


def valid_signature(token: dict, secret: bytes) -> bool:
    try:
        sig = token["signature"]
        if not isinstance(sig, str) or len(sig) != 64:
            return False
        actual = hmac.new(secret, canonical(token["payload"]), hashlib.sha256).hexdigest()
        return hmac.compare_digest(actual, sig)
    except (TypeError, ValueError, KeyError):
        return False


def check(world: dict, token: dict, secret: bytes, mode: str) -> tuple[bool, str]:
    """Authorize only. The guarded executor additionally pins a digest at dispatch."""
    if mode not in ("baseline", "guard"):
        raise ValueError("invalid mode")
    if not valid_signature(token, secret):
        return False, "Approval signature invalid"
    payload = token["payload"]
    if payload.get("binding") != mode:
        return False, "Approval token is for a different verifier"
    if payload.get("request") != world["request"]:
        return False, "Request differs from approved request"
    if payload.get("approved_by") != ["alice", "bob"]:
        return False, "Approval subject differs from expected signers"
    if mode == "baseline":
        return True, "Signed command and identities match (does not inspect effects)"

    approved_manifest = payload.get("manifest")
    if approved_manifest is None:
        return False, "Missing signed dependency manifest"
    current_manifest = derive_manifest(world)
    if approved_manifest["image_digest"] != current_manifest["image_digest"]:
        return False, "Resolved artifact digest changed since approval"
    if approved_manifest["policy_revision"] != current_manifest["policy_revision"]:
        return False, "Policy revision changed: authorization must be renewed"
    signers = set(payload["approved_by"])
    if not all(world["active_approvers"].get(signer, False) for signer in signers):
        return False, "One or more approving identities were revoked"
    if not set(world["required_approvers"]).issubset(signers):
        return False, "Current required approvers have not all authorized the action"
    return True, "Signed intent, artifact identity, policy revision and signers verified"


def apply_event(world: dict, event: str) -> dict:
    updated = copy.deepcopy(world)
    if event == "move_image_tag":
        updated["registry"][TAG] = CHANGED_DIGEST
        desc = "Mutable image tag retargeted to a different artifact"
    elif event == "change_policy":
        updated["policy_revision"] = 2
        updated["required_approvers"] = ["alice", "bob", "carol"]
        desc = "Policy now requires a third approver"
    elif event == "revoke_approver":
        updated["active_approvers"]["bob"] = False
        desc = "Bob revoked; policy explicitly invalidates pending approvals"
    elif event == "edit_note":
        updated["notes"] = "unrelated documentation change"
        desc = "Unrelated documentation changed"
    else:
        raise ValueError(f"unknown event: {event}")
    updated["audit_events"].append({"event": event, "description": desc})
    return updated


def invariant(world: dict, approval: dict, executed_digest: str | None) -> dict:
    """Project-specific invariant: approved artifact, policy and signer authority remain valid."""
    initial = approval["payload"].get("manifest", {})
    issues = []
    if executed_digest is not None and executed_digest != initial.get("image_digest"):
        issues.append("Executed artifact differs from approved artifact digest")
    if world["policy_revision"] != initial.get("policy_revision"):
        issues.append("Execution uses a policy revision different from approval")
    if not all(world["active_approvers"].get(name, False) for name in approval["payload"]["approved_by"]):
        issues.append("Execution relies on an approval from a revoked identity")
    if not set(world["required_approvers"]).issubset(set(approval["payload"]["approved_by"])):
        issues.append("Execution is missing an approver required by current policy")
    return {"satisfied": not issues, "violations": issues}


def experiment(events: list[str] | None = None, *, secret: bytes | None = None) -> dict:
    """Compare baseline to guard from identical starting state; no real side effects."""
    events = list(events or [])
    secret = secret if secret is not None else secrets.token_bytes(32)
    before = initial_world()
    base_token = issue_approval(before, secret, "baseline")
    guard_token = issue_approval(before, secret, "guard")
    after = copy.deepcopy(before)
    for event in events:
        after = apply_event(after, event)

    base_ok, base_reason = check(after, base_token, secret, "baseline")
    guard_ok, guard_reason = check(after, guard_token, secret, "guard")

    # Baseline resolves a mutable tag at dispatch time. Guard only dispatches
    # the approved, immutable digest. This entire executor is synthetic.
    baseline_execution = after["registry"][TAG] if base_ok else None
    guard_execution = guard_token["payload"]["manifest"]["image_digest"] if guard_ok else None
    observed = invariant(after, guard_token, baseline_execution)
    guard_observed = invariant(after, guard_token, guard_execution)

    return {
        "events": events,
        "approved": {
            "request": before["request"],
            "image_digest": derive_manifest(before)["image_digest"],
            "policy_revision": before["policy_revision"],
            "approvers": ["alice", "bob"],
            "token_authenticated": valid_signature(base_token, secret),
            "signature_preview": base_token["signature"][:10] + "…",
        },
        "after": {
            "image_digest": derive_manifest(after)["image_digest"],
            "policy_revision": after["policy_revision"],
            "active_approvers": after["active_approvers"],
            "required_approvers": after["required_approvers"],
            "audit_events": after["audit_events"],
        },
        "baseline": {
            "allowed": base_ok,
            "reason": base_reason,
            "executed_digest": baseline_execution,
            "invariant": observed,
        },
        "guard": {
            "allowed": guard_ok,
            "reason": guard_reason,
            "executed_digest": guard_execution,
            "invariant": guard_observed,
        },
        "finding": "VIOLATION_MISSED_BY_BASELINE" if base_ok and not observed["satisfied"] and not guard_ok else (
            "CLEAN" if base_ok and guard_ok and observed["satisfied"] else "NO_DIFFERENTIAL_FINDING"
        ),
    }


SCENARIOS = [
    {"id": "image", "title": "Mutable artifact", "sub": "Approved command, changed image", "events": ["move_image_tag"], "kind": "Dependency drift"},
    {"id": "policy", "title": "Policy mutation", "sub": "Approval outlives its rules", "events": ["change_policy"], "kind": "Temporal authorization"},
    {"id": "revocation", "title": "Revoked approver", "sub": "Pending approval survives revocation", "events": ["revoke_approver"], "kind": "Identity lifecycle"},
    {"id": "clean", "title": "Unchanged environment", "sub": "Both verifiers must allow", "events": [], "kind": "Positive control"},
    {"id": "unrelated", "title": "Unrelated note edit", "sub": "Guard must not over-block", "events": ["edit_note"], "kind": "Negative control"},
]
EVENTS = ("move_image_tag", "change_policy", "revoke_approver", "edit_note")


def all_scenarios() -> list[dict]:
    return [{**scenario, "result": experiment(scenario["events"])} for scenario in SCENARIOS]


def find_counterexamples(max_depth: int = 2) -> list[dict]:
    """Finite breadth-first enumeration; illustrative bounded model checking."""
    if max_depth not in (1, 2, 3):
        raise ValueError("max_depth must be 1, 2, or 3")
    queue = deque([tuple()])
    visited = {tuple()}
    results = []
    shortest_depth = None
    while queue:
        events = queue.popleft()
        if shortest_depth is not None and len(events) > shortest_depth:
            break
        if events:
            result = experiment(list(events))
            if result["finding"] == "VIOLATION_MISSED_BY_BASELINE":
                shortest_depth = len(events)
                results.append({"events": list(events), "violations": result["baseline"]["invariant"]["violations"]})
                continue
        if len(events) < max_depth:
            for action in EVENTS:
                if action in events:
                    continue
                nxt = (*events, action)
                if nxt not in visited:
                    visited.add(nxt)
                    queue.append(nxt)
    return results


def summarize() -> dict:
    all_results = all_scenarios()
    return {
        "synthetic_scenarios": len(all_results),
        "baseline_missed_invariant_violations": sum(x["result"]["finding"] == "VIOLATION_MISSED_BY_BASELINE" for x in all_results),
        "guard_missed_invariant_violations": sum(x["result"]["guard"]["allowed"] and not x["result"]["guard"]["invariant"]["satisfied"] for x in all_results),
        "safe_controls_accepted_by_guard": sum(x["result"]["guard"]["allowed"] for x in all_results),
        "counterexamples_at_minimum_depth": find_counterexamples(2),
        "scope": "Synthetic local model only; neither Caper nor an external authorization product was run",
    }
