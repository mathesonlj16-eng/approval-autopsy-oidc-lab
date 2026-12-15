import base64
import hashlib
import json
import time
from concurrent.futures import ThreadPoolExecutor
from threading import Barrier

import pytest

from hosted_verifiers import run2
from hosted_verifiers.run3 import ci


def test_run2_replay_and_single_use_approval(tmp_path, monkeypatch):
    monkeypatch.setattr(run2, "ROOT", tmp_path)
    artifact = b"approved artifact"
    expiry = int(time.time()) + 60
    sha = "a" * 40
    config = {
        "run_id": "1",
        "expires": expiry,
        "policy": {"build": {"workflow_sha": sha}},
        "expected_sha256": hashlib.sha256(artifact).hexdigest(),
    }
    (tmp_path / "config.json").write_text(json.dumps(config), encoding="utf-8")

    def verified_identity(token, policy, role):
        return {
            "run": {"run_id": "1", "run_attempt": "1", "sha": sha},
            "expires": expiry,
            "token_id": token,
        }

    monkeypatch.setattr(run2, "verify_token", verified_identity)
    approval = {"slot": "approved"}
    stage = {**approval, "artifact": base64.b64encode(artifact).decode("ascii")}
    assert run2.decide("/stage", "build", stage)[:2] == (200, "staged")
    assert run2.decide("/release", "first", approval)[:2] == (200, "committed")
    assert run2.decide("/release", "first", approval)[:2] == (409, "jwt-replay")
    assert run2.decide("/release", "second", approval)[:2] == (409, "approval-consumed")


def test_run3_concurrent_release_commits_once(tmp_path, monkeypatch):
    root = tmp_path / "state"
    ci.setup(root)
    now = int(time.time())
    nonce, challenge = "a" * 32, "b" * 32
    claims = {
        "nonce": nonce,
        "run": {"run_id": "1"},
        "operation": {"inputs": {}},
        "issued": now,
        "expires": now + 60,
    }
    binding = ci.sha256(b"approval")
    artifact = b"approved artifact"
    digest = ci.sha256(artifact)
    predicate = {
        **claims,
        "approval": binding,
        "challenge": challenge,
        "artifact": digest,
        "metadata": ci.sha256(b"provenance"),
    }
    quarantine = root / "quarantine" / nonce
    quarantine.mkdir(parents=True)
    (quarantine / "artifact").write_bytes(artifact)
    (quarantine / "bundle.json").write_bytes(b"fixture")
    with ci.transaction(root) as db:
        db.execute("INSERT INTO spent VALUES (?, ?, ?)", (nonce, binding, challenge))
        db.execute("INSERT INTO ci_started VALUES (?)", (nonce,))

    def authorized_identity(root, request, role, identity_verifier):
        return claims, {"issued": now, "expires": now + 60, "token_id": request}, binding

    barrier = Barrier(2)

    def verified_attestation(root, cosign, artifact, bundle):
        barrier.wait(timeout=5)
        return predicate

    monkeypatch.setattr(ci, "authorize", authorized_identity)
    monkeypatch.setattr(ci, "check_attestation", verified_attestation)

    def release(token_id):
        try:
            return ci.release(root, token_id, None, True)
        except ci.Denied as error:
            return str(error)

    with ThreadPoolExecutor(max_workers=2) as pool:
        outcomes = list(pool.map(release, ("release-1", "release-2")))

    assert outcomes.count({"nonce": nonce, "artifact": digest, "committed": True}) == 1
    assert outcomes.count("Release already committed") == 1
    with ci.transaction(root) as db:
        assert db.execute("SELECT * FROM released").fetchall() == [(nonce, digest, artifact)]
        assert db.execute("SELECT COUNT(*) FROM oidc_used").fetchone() == (1,)
    monkeypatch.setattr(ci, "check_attestation", lambda *args: predicate)
    with pytest.raises(ci.Denied, match="Release already committed"):
        ci.release(root, "release-3", None, True)
