"""Phase 7 HTTP transport for the existing CI adapter."""
import json
import re
import sqlite3
import subprocess
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from .ci import authorize, consume, release, start
from .enforcement import Denied
from .enforcement_executor import object_json
from .github_oidc import verify_token

ROUTES = {
    '/approval': ({'case'}, None),
    '/release-approval': ({'case'}, None),
    '/consume': ({'approval', 'operation'}, consume),
    '/start': ({'approval', 'operation', 'ticket'}, start),
    '/release': ({'approval'}, release),
}


def handler(root, signing_dir, cosign, identity_verifier):
    class Handler(BaseHTTPRequestHandler):
        def setup(self):
            self.request.settimeout(5)
            super().setup()

        def log_message(self, *_):
            pass

        def reply(self, route, status, decision, result=None):
            print(json.dumps({'route': route, 'status': status, 'decision': decision}), flush=True)
            body = json.dumps({'decision': decision, 'result': result}).encode()
            self.send_response(status)
            self.send_header('Content-Type', 'application/json')
            self.send_header('Cache-Control', 'no-store')
            self.send_header('Content-Length', str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_POST(self):
            if self.path not in ROUTES:
                return self.reply(None, 404, 'unknown-operation')
            route = self.path
            values = self.headers.get_all('Authorization') or []
            if (len(values) != 1 or len(values[0]) > 12000
                    or not re.fullmatch(r'Bearer [\w-]+\.[\w-]+\.[\w-]+', values[0], re.ASCII)):
                return self.reply(route, 401, 'bearer-required')
            lengths = self.headers.get_all('Content-Length') or []
            if (self.headers.get('Transfer-Encoding') or len(lengths) != 1
                    or not re.fullmatch(r'[0-9]{1,5}', lengths[0])
                    or not 1 <= int(lengths[0]) <= 16384):
                return self.reply(route, 413, 'invalid-length')
            try:
                request = object_json(self.rfile.read(int(lengths[0])))
                fields, operation = ROUTES[route]
                if set(request) != fields:
                    return self.reply(route, 400, 'invalid-request')
                request['oidc_token'] = values[0][7:]
                if operation is None:
                    case = request['case']
                    if case not in ('approved', 'revoked', 'substituted', 'forged', 'mismatched'):
                        return self.reply(route, 400, 'invalid-request')
                    role = 'build' if route == '/approval' else 'release'
                    identity = identity_verifier(request['oidc_token'], role)
                    approval = object_json((root / 'approvals' / (case + '.json')).read_bytes())
                    if role == 'build':
                        authorize(root, {**request, 'approval': approval}, role, lambda *_: identity)
                    else:
                        original = approval['body']['claims']['run']
                        if {**identity['run'], 'run_attempt': original['run_attempt']} != original:
                            raise Denied('Approval lookup is scoped to the original run')
                    result = approval
                elif operation is release:
                    result = release(root, request, cosign, True, identity_verifier)
                else:
                    result = operation(root, request, identity_verifier, signing_dir=signing_dir)
            except Denied:
                return self.reply(route, 403, 'authorization-denied')
            except subprocess.CalledProcessError:
                return self.reply(route, 403, 'attestation-denied')
            except (OSError, sqlite3.Error, subprocess.TimeoutExpired):
                return self.reply(route, 503, 'verification-unavailable')
            except (ValueError, TypeError, KeyError, AttributeError):
                return self.reply(route, 400, 'invalid-request')
            return self.reply(route, 200, 'accepted', result)

    return Handler


def main():
    import argparse

    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('state', type=Path)
    parser.add_argument('signing_dir', type=Path)
    parser.add_argument('--cosign', required=True)
    args = parser.parse_args()
    policy = object_json((args.state / 'github-policy.json').read_bytes())

    def authenticate(token, role):
        return verify_token(token, policy, role)

    service = handler(args.state, args.signing_dir, args.cosign, authenticate)
    with ThreadingHTTPServer(('0.0.0.0', 8080), service) as server:
        server.serve_forever()


if __name__ == '__main__':
    main()
