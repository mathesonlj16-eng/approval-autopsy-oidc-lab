"""Single-use CI authorization adapter. JSON commands read stdin."""
from __future__ import annotations

import argparse
import base64
import json
import re
import secrets
import sqlite3
import subprocess
import sys
import tempfile
import time
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from .core import canonical
from .enforcement import Denied, fresh, sign, verify
from .enforcement_executor import inspect_build, object_json
from .independent import initialize, private, public, transaction, valid_nonce
from .platform_lab import PLATFORMS
from .workflow_lab import IMAGE_RE, sha256

TTL = 300
PREDICATE = 'https://example.invalid/approval-autopsy/ci-build/v1'
AUDIENCE = 'approval-autopsy-ci/v1'
RUN_FIELDS = {
    'repository': r'[\w.-]+/[\w.-]+',
    'repository_id': r'[1-9][0-9]*',
    'sha': r'[a-f0-9]{40}',
    'workflow_ref': r'[^@]+/\.github/workflows/[^@]+@refs/.+',
    'workflow_sha': r'[a-f0-9]{40}',
    'run_id': r'[1-9][0-9]*',
    'run_attempt': r'[1-9][0-9]*',
}


def validate_run(run):
    if not isinstance(run, dict) or set(run) != set(RUN_FIELDS):
        raise Denied('Invalid CI run schema')
    for key, pattern in RUN_FIELDS.items():
        if not isinstance(run[key], str) or not re.fullmatch(pattern, run[key], re.ASCII):
            raise Denied(f'Invalid CI run field: {key}')
    if not run['workflow_ref'].startswith(run['repository'] + '/.github/workflows/'):
        raise Denied('Workflow belongs to another repository')


def validate_operation(operation):
    if (not isinstance(operation, dict) or set(operation) != {'name', 'platform', 'inputs'}
            or not isinstance(operation['name'], str) or not operation['name']
            or operation['platform'] not in PLATFORMS
            or not isinstance(operation['inputs'], dict) or not operation['inputs']
            or not all(isinstance(digest, str) and IMAGE_RE.fullmatch(digest)
                       for digest in operation['inputs'].values())):
        raise Denied('Invalid operation or input digests')


def timed(root, role, kind, claims, lifetime=TTL):
    now = int(time.time())
    if type(lifetime) is not int or not 0 < lifetime <= TTL:
        raise Denied('Invalid lifetime')
    return sign(private(root, role), kind, {**claims, 'issued': now, 'expires': now+lifetime})


def setup(root):
    initialize(root)
    key = Ed25519PrivateKey.generate()
    (root / 'identity.private').write_bytes(key.private_bytes_raw())
    (root / 'identity.public').write_bytes(key.public_key().public_bytes_raw())
    with transaction(root) as db:
        db.execute('CREATE TABLE ci_started (nonce TEXT PRIMARY KEY)')
        db.execute('CREATE TABLE oidc_used (token_id TEXT PRIMARY KEY)')


def authorize(root, req, role, identity_verifier=None):
    envelope = req['approval']
    claims = verify(public(root, 'issuer'), envelope, 'ci-approval/v1')
    if identity_verifier is None and (root / 'github-policy.json').exists():
        raise Denied('GitHub state requires production identity')
    identity = (verify(public(root, 'identity'), req['identity'], 'ci-identity/v1')
                if identity_verifier is None else identity_verifier(req['oidc_token'], role))
    validate_run(claims['run'])
    validate_operation(claims['operation'])
    valid_nonce(claims['nonce'])
    if ((identity_verifier is None and identity.get('audience') != AUDIENCE)
            or identity.get('role') != role
            or identity.get('run') != claims['run']):
        raise Denied('Authenticated CI run or role differs from approval')
    fresh(identity, int(time.time()), TTL)
    fresh(claims, int(time.time()), TTL)
    return claims, identity, sha256(canonical(envelope))


def active(db, claims, identity):
    now = int(time.time())
    fresh(claims, now, TTL)
    fresh(identity, now, TTL)
    if db.execute('SELECT 1 FROM revoked WHERE nonce=?', (claims['nonce'],)).fetchone():
        raise Denied('Approval revoked')


def spend_identity(db, identity):
    if 'token_id' in identity:
        try:
            db.execute('INSERT INTO oidc_used VALUES (?)', (identity['token_id'],))
        except sqlite3.IntegrityError as exc:
            raise Denied('OIDC token already used') from exc


def consume(root, req, identity_verifier=None, *, signing_dir=None):
    claims, identity, binding = authorize(root, req, 'build', identity_verifier)
    if req['operation'] != claims['operation']:
        raise Denied('Proposed operation differs from approval')
    nonce = claims['nonce']
    challenge = secrets.token_hex(16)
    with transaction(root) as db:
        active(db, claims, identity)
        spend_identity(db, identity)
        try:
            db.execute('INSERT INTO spent VALUES (?, ?, ?)', (nonce, binding, challenge))
        except sqlite3.IntegrityError as exc:
            raise Denied('Approval already consumed') from exc
    return sign(private(signing_dir or root, 'dispatch'), 'ci-dispatch/v1', {
        'nonce': nonce, 'binding': binding, 'challenge': challenge,
    })


def assert_reservation(db, claims, binding, challenge):
    row = db.execute('SELECT approval, challenge FROM spent WHERE nonce=?',
                     (claims['nonce'],)).fetchone()
    if row != (binding, challenge):
        raise Denied('No matching dispatch reservation')


def start(root, req, identity_verifier=None, *, signing_dir=None):
    claims, identity, binding = authorize(root, req, 'build', identity_verifier)
    ticket = verify(public(root, 'dispatch'), req['ticket'], 'ci-dispatch/v1')
    if ticket.get('nonce') != claims['nonce'] or ticket.get('binding') != binding:
        raise Denied('Dispatch ticket mismatch')
    if req['operation'] != claims['operation']:
        raise Denied('Executor operation differs from approval')
    challenge = valid_nonce(ticket.get('challenge'))
    with transaction(root) as db:
        active(db, claims, identity)
        assert_reservation(db, claims, binding, challenge)
        spend_identity(db, identity)
        try:
            db.execute('INSERT INTO ci_started VALUES (?)', (claims['nonce'],))
        except sqlite3.IntegrityError as exc:
            raise Denied('Executor start already claimed') from exc
    return sign(private(signing_dir or root, 'dispatch'), 'ci-execution/v1', {
        'approval': binding, 'nonce': claims['nonce'], 'challenge': challenge,
        'run': claims['run'], 'operation': claims['operation'],
        'issued': claims['issued'], 'expires': claims['expires'],
    })


def check_attestation(root, cosign, artifact, bundle):
    # Verify private copies of the exact bytes subsequently checked and committed.
    with tempfile.TemporaryDirectory() as name:
        folder = Path(name)
        blob = folder / 'artifact'
        signed = folder / 'bundle.json'
        blob.write_bytes(artifact)
        signed.write_bytes(bundle)
        subprocess.run([
            cosign, 'verify-blob-attestation', '--key', str(root / 'cosign.pub'),
            '--trusted-root', str(root / 'cosign-trust.json'), '--insecure-ignore-tlog',
            '--type', PREDICATE, '--bundle', str(signed), str(blob),
        ], capture_output=True, check=True, timeout=30)
    statement = object_json(base64.b64decode(
        object_json(bundle)['dsseEnvelope']['payload'], validate=True))
    if statement['predicateType'] != PREDICATE:
        raise Denied('Unexpected attestation predicate type')
    return statement['predicate']


def release(root, req, cosign, commit, identity_verifier=None):
    claims, identity, binding = authorize(root, req, 'release', identity_verifier)
    nonce = claims['nonce']
    directory = root / 'quarantine' / nonce
    artifact = (directory / 'artifact').read_bytes()
    bundle = (directory / 'bundle.json').read_bytes()
    predicate = check_attestation(root, cosign, artifact, bundle)
    digest = sha256(artifact)
    expected_digest = claims['operation']['inputs'].get('expected_artifact')
    if expected_digest is not None and expected_digest != digest:
        raise Denied('Artifact differs from independently approved output')
    fresh(predicate, int(time.time()), TTL)
    if (predicate.get('approval') != binding or predicate.get('nonce') != nonce
            or predicate.get('run') != claims['run']
            or predicate.get('operation') != claims['operation']
            or predicate.get('artifact') != digest
            or not isinstance(predicate.get('metadata'), str)
            or not IMAGE_RE.fullmatch(predicate['metadata'])):
        raise Denied('Attested execution differs from approval or artifact')
    if identity_verifier is not None:
        metadata = (directory / 'provenance.json').read_bytes()
        if sha256(metadata) != predicate['metadata']:
            raise Denied('Staged Buildx provenance differs from signed evidence')
        operation = claims['operation']
        inspect_build(metadata, artifact, {
            'manifest': operation['inputs']['manifest'],
            'platform': operation['platform'],
        }, [])
    challenge = valid_nonce(predicate.get('challenge'))
    with transaction(root) as db:
        active(db, claims, identity)
        fresh(predicate, int(time.time()), TTL)
        assert_reservation(db, claims, binding, challenge)
        if not db.execute('SELECT 1 FROM ci_started WHERE nonce=?', (nonce,)).fetchone():
            raise Denied('No recorded executor start')
        if db.execute('SELECT 1 FROM released WHERE nonce=?', (nonce,)).fetchone():
            raise Denied('Release already committed')
        if commit:
            spend_identity(db, identity)
            db.execute('INSERT INTO released VALUES (?, ?, ?)', (nonce, digest, artifact))
    return {'nonce': nonce, 'artifact': digest, 'committed': commit}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('command', choices=('init-test', 'issue-test', 'identity-test',
                        'consume', 'start', 'check', 'release', 'revoke'))
    parser.add_argument('state', type=Path)
    parser.add_argument('--cosign', default='cosign')
    parser.add_argument('--signing-dir', type=Path, help='Operator-owned dispatcher key directory')
    parser.add_argument('--mode', choices=('local', 'production'), default='local')
    args = parser.parse_args()
    root = args.state.resolve()
    try:
        identity_verifier = None
        if args.mode == 'production':
            if args.command not in ('consume', 'start', 'check', 'release'):
                raise Denied('Production job commands cannot issue or revoke authorization')
            if not (root / 'github-policy.json').is_file():
                raise Denied('Production disabled until a trusted CI identity verifier is configured')
            from .github_oidc import verify_token
            policy = object_json((root / 'github-policy.json').read_bytes())
            identity_verifier = lambda token, role: verify_token(token, policy, role)
        if args.command == 'init-test':
            setup(root)
            return
        if (root / 'github-policy.json').exists() and args.command in ('issue-test', 'identity-test'):
            raise Denied('Synthetic issuance is disabled for GitHub state')
        req = object_json(sys.stdin.buffer.read())
        if args.command == 'issue-test':
            validate_run(req['run'])
            validate_operation(req['operation'])
            result = timed(root, 'issuer', 'ci-approval/v1', {
                'run': req['run'], 'operation': req['operation'], 'nonce': secrets.token_hex(16),
            }, req.get('ttl', TTL))
        elif args.command == 'identity-test':
            validate_run(req['run'])
            if req['role'] not in ('build', 'release'):
                raise Denied('Invalid CI role')
            result = timed(root, 'identity', 'ci-identity/v1', {
                'run': req['run'], 'role': req['role'], 'audience': AUDIENCE,
            })
        elif args.command in ('check', 'release'):
            result = release(root, req, args.cosign, args.command == 'release', identity_verifier)
        elif args.command == 'consume':
            result = consume(root, req, identity_verifier, signing_dir=args.signing_dir)
        elif args.command == 'start':
            result = start(root, req, identity_verifier, signing_dir=args.signing_dir)
        else:
            with transaction(root) as db:
                db.execute('INSERT OR IGNORE INTO revoked VALUES (?)', (valid_nonce(req['nonce']),))
            result = {'revoked': True}
        print(json.dumps(result))
    except subprocess.CalledProcessError:
        print('Cosign rejected build evidence', file=sys.stderr)
        sys.exit(2)
    except (OSError, ValueError, KeyError, TypeError, sqlite3.Error,
            subprocess.TimeoutExpired) as exc:
        print(str(exc), file=sys.stderr)
        sys.exit(2)


if __name__ == '__main__':
    main()
