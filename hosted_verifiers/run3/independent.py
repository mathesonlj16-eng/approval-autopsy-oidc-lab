"""Process entry points for the disposable approval and release workflow."""
from __future__ import annotations

import argparse
import json
import os
import re
import secrets
import sqlite3
import subprocess
import sys
import time
from contextlib import contextmanager
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey, Ed25519PublicKey,
)

from .core import canonical
from .enforcement import Denied, fresh, sign, verify
from .enforcement_executor import BuildxExecutor, object_json
from .workflow_lab import IMAGE_RE, sha256

MAX_LIFETIME = 300


def private(root, role):
    return Ed25519PrivateKey.from_private_bytes((root / f'{role}.private').read_bytes())


def public(root, role):
    return Ed25519PublicKey.from_public_bytes((root / f'{role}.public').read_bytes())


@contextmanager
def transaction(root):
    db = sqlite3.connect(root / 'authorization.db', isolation_level=None, timeout=30)
    try:
        db.execute('BEGIN IMMEDIATE')
        yield db
        db.commit()
    except BaseException:
        db.rollback()
        raise
    finally:
        db.close()


def initialize(root):
    root.mkdir()
    for name in ('issuer', 'dispatch', 'executor'):
        key = Ed25519PrivateKey.generate()
        (root / f'{name}.private').write_bytes(key.private_bytes_raw())
        (root / f'{name}.public').write_bytes(key.public_key().public_bytes_raw())
    (root / 'quarantine').mkdir()
    with transaction(root) as db:
        db.execute('CREATE TABLE spent (nonce TEXT PRIMARY KEY, approval TEXT, challenge TEXT)')
        db.execute('CREATE TABLE revoked (nonce TEXT PRIMARY KEY)')
        db.execute('CREATE TABLE released (nonce TEXT PRIMARY KEY, digest TEXT, artifact BLOB)')


def valid_nonce(value):
    if not isinstance(value, str) or not re.fullmatch('[0-9a-f]{32}', value):
        raise Denied('Invalid nonce')
    return value


def approval(root, envelope):
    claims = verify(public(root, 'issuer'), envelope, 'p3-approval')
    fresh(claims, int(time.time()), MAX_LIFETIME)
    valid_nonce(claims.get('nonce'))
    return claims


def issue(root, request):
    now = int(time.time())
    start = now - request.get('age', 0)
    return sign(private(root, 'issuer'), 'p3-approval', {
        'nonce': secrets.token_hex(16), 'operation': request['operation'],
        'issued': start, 'expires': start + MAX_LIFETIME,
    })


def assert_active(db, claims):
    fresh(claims, int(time.time()), MAX_LIFETIME)
    if db.execute('SELECT 1 FROM revoked WHERE nonce=?', (claims['nonce'],)).fetchone():
        raise Denied('Approval revoked')


def dispatch(root, registry, request):
    if set(request) != {'approval', 'platform', 'context'}:
        raise Denied('Unexpected request fields')
    envelope = request['approval']
    claims = approval(root, envelope)
    operation = claims['operation']
    if (request['platform'] != operation['platform']
            or request['context'] != operation['context']):
        raise Denied('Requested operation differs from approval')
    nonce = claims['nonce']
    challenge = secrets.token_hex(16)
    binding = sha256(canonical(envelope))
    with transaction(root) as db:
        assert_active(db, claims)
        try:
            db.execute('INSERT INTO spent VALUES (?, ?, ?)', (nonce, binding, challenge))
        except sqlite3.IntegrityError as exc:
            raise Denied('Approval already consumed') from exc
    ticket = sign(private(root, 'dispatch'), 'p3-dispatch', {
        'challenge': challenge, 'binding': binding, 'nonce': nonce,
    })
    child = subprocess.run(
        [sys.executable, '-m', 'approval_autopsy.independent',
         'execute', str(root), str(registry)],
        input=canonical({'approval': envelope, 'ticket': ticket}),
        capture_output=True, check=False,
    )
    if child.returncode:
        raise Denied(f'Executor stopped after reservation: {child.stderr.decode(errors="replace").strip()}')
    return object_json(child.stdout)


def execute(root, registry, request):
    envelope = request['approval']
    claims = approval(root, envelope)
    ticket = verify(public(root, 'dispatch'), request['ticket'], 'p3-dispatch')
    nonce = claims['nonce']
    challenge = valid_nonce(ticket.get('challenge'))
    binding = sha256(canonical(envelope))
    if ticket.get('binding') != binding or ticket.get('nonce') != nonce:
        raise Denied('Dispatch ticket does not authorize this approval')
    directory = root / 'quarantine' / nonce
    with transaction(root) as db:
        assert_active(db, claims)
        row = db.execute('SELECT approval, challenge FROM spent WHERE nonce=?', (nonce,)).fetchone()
        if row != (binding, challenge):
            raise Denied('No matching dispatch reservation')
        try:
            directory.mkdir()
        except FileExistsError as exc:
            raise Denied('Executor already started for this nonce') from exc
    # The runner can hold this trusted test barrier after reservation and stop
    # the executor process before invoking Docker.
    if os.environ.get('AUTOPSY_P3_INTERRUPT_NONCE') == nonce:
        (directory / 'executor.pid').write_text(str(os.getpid()), encoding='ascii')
        time.sleep(MAX_LIFETIME)
    executor = BuildxExecutor(private(root, 'executor'), registry, directory,
                              environment=os.environ)
    plan = executor.plan(claims['operation']['platform'])
    if plan[0] != claims['operation']:
        raise Denied('Executor resolved a different operation')
    artifact, result = executor.build(plan, challenge, nonce)
    (directory / 'artifact.tar').write_bytes(artifact)
    (directory / 'receipt.json').write_bytes(canonical(result))
    return {'receipt': result, 'executor_pid': os.getpid()}


def release(root, request):
    envelope = request['approval']
    claims = approval(root, envelope)
    nonce = claims['nonce']
    evidence = verify(public(root, 'executor'), request.get('receipt'), 'build')
    fresh(evidence, int(time.time()), MAX_LIFETIME)
    with transaction(root) as db:
        assert_active(db, claims)
        fresh(evidence, int(time.time()), MAX_LIFETIME)
        row = db.execute('SELECT approval, challenge FROM spent WHERE nonce=?', (nonce,)).fetchone()
        if row != (sha256(canonical(envelope)), evidence.get('challenge')):
            raise Denied('No matching dispatch reservation')
        if (evidence.get('nonce') != nonce or evidence.get('operation') != claims['operation']
                or not isinstance(evidence.get('metadata'), str)
                or not IMAGE_RE.fullmatch(evidence['metadata'])):
            raise Denied('Executor receipt does not match the authorization')
        if db.execute('SELECT 1 FROM released WHERE nonce=?', (nonce,)).fetchone():
            raise Denied('Release already committed')
        directory = root / 'quarantine' / nonce
        artifact = (directory / 'artifact.tar').read_bytes()
        if (evidence.get('artifact') != sha256(artifact)
                or evidence['metadata'] != sha256((directory / 'build-1.json').read_bytes())):
            raise Denied('Quarantined output or provenance was substituted')
        assert_active(db, claims)
        fresh(evidence, int(time.time()), MAX_LIFETIME)
        db.execute('INSERT INTO released VALUES (?, ?, ?)', (nonce, evidence['artifact'], artifact))
    return {'released': evidence['artifact'], 'verifier_pid': os.getpid()}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('role', choices=('init', 'issue', 'dispatch', 'execute', 'release', 'revoke'))
    parser.add_argument('root', type=Path)
    parser.add_argument('registry', type=Path, nargs='?')
    args = parser.parse_args()
    try:
        if args.role == 'init':
            initialize(args.root)
            return
        request = object_json(sys.stdin.buffer.read())
        if args.role == 'dispatch':
            result = dispatch(args.root, args.registry, request)
        elif args.role == 'execute':
            result = execute(args.root, args.registry, request)
        elif args.role == 'revoke':
            with transaction(args.root) as db:
                db.execute('INSERT OR IGNORE INTO revoked VALUES (?)', (valid_nonce(request['nonce']),))
            result = {'revoked': True}
        elif args.role == 'issue':
            result = issue(args.root, request)
        else:
            result = release(args.root, request)
        print(json.dumps(result))
    except (Denied, OSError, ValueError, KeyError, TypeError, sqlite3.Error,
            subprocess.SubprocessError) as exc:
        print(str(exc), file=sys.stderr)
        sys.exit(2)


if __name__ == '__main__':
    main()
