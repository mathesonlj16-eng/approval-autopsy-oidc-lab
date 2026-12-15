"""One-shot authorization for a local build and an independently gated release."""
from __future__ import annotations

import json
import re
import secrets
import threading
import time
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from .core import canonical
from .workflow_lab import IMAGE_RE, sha256


class Denied(ValueError):
    """The protected operation cannot be authorized."""


def sign(key: Ed25519PrivateKey, kind: str, claims: dict) -> dict:
    body = {'version': 1, 'kind': kind, 'claims': claims}
    return {'body': body, 'signature': key.sign(canonical(body)).hex()}


def verify(key, envelope: dict, kind: str) -> dict:
    try:
        body = envelope['body']
        signature = envelope['signature']
        if not isinstance(signature, str) or not re.fullmatch('[a-f0-9]{128}', signature):
            raise ValueError('Bad signature encoding')
        encoded = canonical(body)
        key.verify(bytes.fromhex(signature), encoded)
        body = json.loads(encoded)
        if (body['version'] != 1 or body['kind'] != kind
                or not isinstance(body['claims'], dict)):
            raise ValueError('Wrong evidence type')
        return body['claims']
    except (InvalidSignature, KeyError, TypeError, ValueError, AttributeError) as exc:
        raise Denied(f'Invalid or missing {kind} signature or claims') from exc


def fresh(claims: dict, now: int, limit: int) -> None:
    issued = claims.get('issued')
    expires = claims.get('expires')
    if (type(issued) is not int or type(expires) is not int
            or not issued <= now < expires or expires - issued > limit):
        raise Denied('Evidence is stale or outside its validity window')


class Gate:
    """The configured executor and release directory are server-owned."""

    def __init__(self, approver, executor_key, executor, release_dir: Path,
                 *, clock=time.time, lifetime=300):
        self.approver = approver
        self.executor_key = executor_key
        self.executor = executor
        self.release_dir = release_dir
        self.clock = clock
        self.lifetime = lifetime
        self.lock = threading.Lock()
        self.used = set()
        self.pending = {}

    def dispatch(self, approval: dict, request: dict) -> tuple[str, dict]:
        if (not isinstance(request, dict) or set(request) != {'platform'}
                or not isinstance(request['platform'], str)):
            raise Denied('Request accepts only a platform selector, never evidence')
        approved = verify(self.approver, approval, 'approval')
        now = int(self.clock())
        fresh(approved, now, self.lifetime)
        operation = approved.get('operation')
        nonce = approved.get('nonce')
        if not isinstance(nonce, str) or not re.fullmatch('[a-f0-9]{32}', nonce):
            raise Denied('Invalid approval nonce')
        challenge = secrets.token_hex(16)
        plan, evidence = self.executor.prepare(request['platform'], challenge, nonce, now)
        observed = verify(self.executor_key, evidence, 'dispatch')
        with self.lock:
            now = int(self.clock())
            fresh(approved, now, self.lifetime)
            fresh(observed, now, self.lifetime)
            if (not isinstance(operation, dict) or observed.get('operation') != operation
                    or observed.get('challenge') != challenge or observed.get('nonce') != nonce
                    or operation.get('platform') != request['platform']):
                raise Denied('Authenticated executor plan differs from signed approval')
            if nonce in self.used:
                raise Denied('Approval already consumed')
            self.used.add(nonce)
        artifact, receipt = self.executor.build(plan, challenge, nonce)
        with self.lock:
            self.pending[challenge] = (approved, artifact)
        return challenge, receipt

    def release(self, challenge: str, receipt: dict) -> Path:
        if not isinstance(challenge, str) or not re.fullmatch('[a-f0-9]{32}', challenge):
            raise Denied('Invalid build challenge')
        observed = verify(self.executor_key, receipt, 'build')
        with self.lock:
            now = int(self.clock())
            fresh(observed, now, self.lifetime)
            if challenge not in self.pending:
                raise Denied('No pending build for this challenge')
            approved, artifact = self.pending[challenge]
            fresh(approved, now, self.lifetime)
            if (observed.get('challenge') != challenge
                    or observed.get('nonce') != approved['nonce']
                    or observed.get('operation') != approved['operation']
                    or not isinstance(observed.get('metadata'), str)
                    or not IMAGE_RE.fullmatch(observed['metadata'])
                    or observed.get('artifact') != sha256(artifact)):
                raise Denied('Authenticated build differs from the approval or staged artifact')
            output = self.release_dir / f'{challenge}.tar'
            # Publish complete bytes with a same-directory, non-overwriting atomic link.
            staging = self.release_dir / f'.{challenge}.pending'
            stream = staging.open('xb')
            try:
                with stream:
                    stream.write(artifact)
                output.hardlink_to(staging)
            finally:
                staging.unlink()
            del self.pending[challenge]
            return output
