"""Disposable Phase 7 verifier. Only two authenticated POST operations."""
import base64
import hashlib
import json
import os
import re
import sqlite3
import time
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

from oidc_verifier import Denied, verify_token

ROOT = Path('/state')
CASES = {'approved', 'revoked', 'substituted'}


def connect():
    db = sqlite3.connect(ROOT / 'ledger.db', isolation_level=None)
    db.executescript("""
        CREATE TABLE IF NOT EXISTS staged (slot TEXT PRIMARY KEY, artifact BLOB);
        CREATE TABLE IF NOT EXISTS revoked (slot TEXT PRIMARY KEY);
        CREATE TABLE IF NOT EXISTS released (slot TEXT PRIMARY KEY, digest TEXT, artifact BLOB);
        CREATE TABLE IF NOT EXISTS seen (jti TEXT PRIMARY KEY);
    """)
    return db


def decide(route, token, body):
    config = json.loads((ROOT / 'config.json').read_bytes())
    role = 'build' if route == '/stage' else 'release'
    try:
        identity = verify_token(token, config['policy'], role)
    except (Denied, ValueError, KeyError, TypeError):
        return 403, 'identity-denied', None
    run = identity['run']
    run_info = {k: run[k] for k in ('run_id', 'run_attempt')}
    if run['run_id'] != config['run_id'] or run['run_attempt'] != '1':
        return 403, 'run-attempt-mismatch', run_info
    if run['sha'] != config['policy']['build']['workflow_sha']:
        return 403, 'source-mismatch', run_info
    slot = body.get('slot')
    fields = {'slot', 'artifact'} if role == 'build' else {'slot'}
    if not isinstance(slot, str) or slot not in CASES or set(body) != fields:
        return 400, 'invalid-request', run_info
    artifact = None
    if role == 'build':
        artifact = base64.b64decode(body['artifact'], validate=True)
        if len(artifact) > 1024:
            return 413, 'artifact-too-large', run_info
    db = connect()
    try:
        db.execute('BEGIN IMMEDIATE')
        if int(time.time()) >= min(config['expires'], identity['expires']):
            return 403, 'expired', run_info
        if db.execute('SELECT 1 FROM seen WHERE jti=?', (identity['token_id'],)).fetchone():
            return 409, 'jwt-replay', run_info
        if db.execute('SELECT 1 FROM revoked WHERE slot=?', (slot,)).fetchone():
            return 403, 'revoked', run_info
        if role == 'build':
            if db.execute('SELECT 1 FROM staged WHERE slot=?', (slot,)).fetchone():
                return 409, 'already-staged', run_info
            db.execute('INSERT INTO staged VALUES (?,?)', (slot, artifact))
        else:
            if db.execute('SELECT 1 FROM released WHERE slot=?', (slot,)).fetchone():
                return 409, 'approval-consumed', run_info
            row = db.execute('SELECT artifact FROM staged WHERE slot=?', (slot,)).fetchone()
            if not row:
                return 409, 'missing-stage', run_info
            artifact, = row
            digest = hashlib.sha256(artifact).hexdigest()
            if digest != config['expected_sha256']:
                return 403, 'artifact-mismatch', run_info
            db.execute('INSERT INTO released VALUES (?,?,?)', (slot, digest, artifact))
        db.execute('INSERT INTO seen VALUES (?)', (identity['token_id'],))
        db.commit()
        return 200, 'staged' if role == 'build' else 'committed', run_info
    finally:
        db.close()


class Handler(BaseHTTPRequestHandler):
    def setup(self):
        self.request.settimeout(5)
        super().setup()

    def log_message(self, *_):
        pass

    def reply(self, status, code, run=None, slot=None, route=None):
        print(json.dumps({'status': status, 'decision': code, 'route': route,
                          'slot': slot, 'run': run}), flush=True)
        encoded = json.dumps({'decision': code}).encode()
        self.send_response(status)
        self.send_header('Content-Type', 'application/json')
        self.send_header('Content-Length', str(len(encoded)))
        self.end_headers()
        self.wfile.write(encoded)

    def do_POST(self):
        route = self.path
        if route not in ('/stage', '/release'):
            return self.reply(404, 'unknown-operation')
        authorization = self.headers.get_all('Authorization') or []
        if len(authorization) != 1 or not re.fullmatch(
            r'Bearer [A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+', authorization[0]
        ) or len(authorization[0]) > 10000:
            return self.reply(401, 'bearer-required', route=route)
        lengths = self.headers.get_all('Content-Length') or []
        if (self.headers.get('Transfer-Encoding') or len(lengths) != 1
                or not lengths[0].isdigit() or len(lengths[0]) > 4
                or not 1 <= int(lengths[0]) <= 2048):
            return self.reply(413, 'invalid-length', route=route)
        try:
            body = json.loads(self.rfile.read(int(lengths[0])))
            if not isinstance(body, dict):
                raise ValueError
            status, code, run = decide(route, authorization[0][7:], body)
        except (ValueError, TypeError, KeyError):
            return self.reply(400, 'invalid-request', route=route)
        except (OSError, sqlite3.Error):
            return self.reply(503, 'unavailable', route=route)
        slot = body.get('slot')
        self.reply(status, code, run, slot if isinstance(slot, str) and slot in CASES else None, route)


if __name__ == '__main__':
    HTTPServer(('0.0.0.0', 8080), Handler).serve_forever()
