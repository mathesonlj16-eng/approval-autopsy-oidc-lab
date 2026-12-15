"""Read-only, file-grounded GitHub Actions build-dependency experiment.

Parses a STRICTLY SUPPORTED SUBSET of valid Actions YAML and Dockerfile syntax,
then resolves FROM image references from a local mock registry JSON file.
This never executes GitHub Actions, Docker, a network request, or a deployment.
All cryptographic approvals are HMAC demonstrations and not identity proofs.
"""
from __future__ import annotations

import argparse
import copy
import hashlib
import hmac
import json
import re
import secrets
import shlex
import shutil
import tempfile
from pathlib import Path
from typing import Any

from .core import canonical

ROOT = Path(__file__).resolve().parent.parent
FIXTURE = ROOT / 'fixtures' / 'github-actions'
WORKFLOW = FIXTURE / '.github' / 'workflows' / 'release.yml'
IMAGE_RE = re.compile(r'^sha256:[a-f0-9]{64}$')
SHA_RE = re.compile(r'^[a-f0-9]{40}$')


class UnsupportedInput(ValueError):
    """Cannot establish required evidence; refuse to call the workflow safe."""


def sha256(data: bytes) -> str:
    return 'sha256:' + hashlib.sha256(data).hexdigest()


def _yaml(path: Path) -> dict:
    try:
        import yaml
    except ImportError as exc:
        raise UnsupportedInput('This workflow experiment requires PyYAML: python -m pip install -r requirements-lab.txt') from exc
    class StrictLoader(yaml.BaseLoader):
        def construct_mapping(self, node, deep=False):
            mapping = {}
            for key_node, value_node in node.value:
                key = self.construct_object(key_node, deep=deep)
                if key in mapping:
                    raise UnsupportedInput(f'Duplicate YAML key: {key}')
                mapping[key] = self.construct_object(value_node, deep=deep)
            return mapping

    try:
        # BaseLoader preserves the literal "on" key (safe_load uses YAML 1.1 booleans).
        data = yaml.load(path.read_text(encoding='utf-8'), Loader=StrictLoader)
    except (OSError, yaml.YAMLError) as exc:
        raise UnsupportedInput(f'Cannot parse workflow YAML: {exc}') from exc
    if not isinstance(data, dict):
        raise UnsupportedInput('Workflow YAML must be an object')
    return data


def confined(root: Path, candidate: str) -> Path:
    if not isinstance(candidate, str) or not candidate or '${{' in candidate:
        raise UnsupportedInput('Dynamic or missing local paths cannot be traced')
    p = Path(candidate)
    if p.is_absolute() or '..' in p.parts or re.match(r'^[A-Za-z]:', candidate):
        raise UnsupportedInput('Path escapes the supplied checkout')
    root = root.resolve()
    path = (root / p).resolve()
    if not path.is_relative_to(root) or not path.is_file():
        raise UnsupportedInput(f'Path is missing or escapes checkout: {candidate}')
    return path


def parse_workflow(repo: Path, workflow: Path) -> dict:
    repo = repo.resolve()
    workflow = workflow.resolve()
    if not workflow.is_relative_to(repo) or not workflow.is_file():
        raise UnsupportedInput('Workflow must be a local checked-in file')
    data = _yaml(workflow)
    trigger = data.get('on')
    if not isinstance(trigger, dict) or set(trigger) != {'workflow_dispatch'}:
        raise UnsupportedInput('Only manual workflow_dispatch fixtures are supported')
    if data.get('permissions') != {'contents':'read'}:
        raise UnsupportedInput('Fixture must declare contents: read and no other token permissions')
    jobs = data.get('jobs')
    if not isinstance(jobs, dict) or len(jobs) != 1:
        raise UnsupportedInput('Exactly one fixture build job is supported')
    job_id, job = next(iter(jobs.items()))
    steps = job.get('steps') if isinstance(job, dict) else None
    if not isinstance(steps, list) or len(steps) != 2:
        raise UnsupportedInput('Only a pinned checkout followed by one build action is supported')
    checkout, build = steps
    if not isinstance(checkout, dict) or not isinstance(build, dict):
        raise UnsupportedInput('Unsupported step representation')
    checkout_ref = checkout.get('uses', '')
    if not checkout_ref.startswith('actions/checkout@') or not SHA_RE.fullmatch(checkout_ref.split('@')[-1]):
        raise UnsupportedInput('Checkout must pin a full commit SHA')
    if checkout.get('with', {}).get('persist-credentials') != 'false':
        raise UnsupportedInput('Fixture checkout must not persist GitHub credentials')
    build_ref = build.get('uses', '')
    if not re.fullmatch(r'docker/build-push-action@[a-f0-9]{40}', build_ref):
        raise UnsupportedInput('Fixture must pin docker/build-push-action to a full SHA')
    opts = build.get('with')
    if not isinstance(opts, dict) or opts.get('push') != 'false':
        raise UnsupportedInput('Fixture must build without pushing an image')
    context = opts.get('context')
    file_ref = opts.get('file')
    if not isinstance(context, str) or not isinstance(file_ref, str):
        raise UnsupportedInput('Build context and Dockerfile must be static')
    context_path = confined(repo, context + '/Dockerfile').parent
    dockerfile = confined(repo, file_ref)
    if not dockerfile.is_relative_to(context_path):
        raise UnsupportedInput('Dockerfile must be within the build context')
    return {
        'job': job_id,
        'checkout_action': checkout_ref,
        'build_action': build_ref,
        'context_path': context_path,
        'dockerfile': dockerfile,
        'workflow': workflow,
    }


def docker_dependencies(context: Path, dockerfile: Path) -> tuple[list[str], dict[str,str], list[dict]]:
    bases: list[str] = []
    sources: dict[str,str] = {}
    locations: list[dict] = []
    content = dockerfile.read_text(encoding='utf-8')
    permitted = {'FROM', 'WORKDIR', 'COPY', 'CMD', 'LABEL', 'EXPOSE'}
    for line_num, line in enumerate(content.splitlines(), 1):
        text = line.strip()
        if not text or text.startswith('#'):
            continue
        operation, _, operands = text.partition(' ')
        operation = operation.upper()
        if operation not in permitted:
            raise UnsupportedInput(f'Dockerfile line {line_num}: unsupported instruction {operation}')
        if operation == 'FROM':
            parts = operands.split()
            if len(parts) != 1 or '${' in parts[0] or parts[0].startswith('--'):
                raise UnsupportedInput(f'Dockerfile line {line_num}: dynamic/multistage FROM unsupported')
            bases.append(parts[0])
            locations.append({'file':str(dockerfile),'line':line_num,'instruction':'FROM','value':parts[0]})
        elif operation == 'COPY':
            if operands.startswith('['):
                raise UnsupportedInput('JSON COPY syntax is unsupported')
            try:
                parts = shlex.split(operands)
            except ValueError as exc:
                raise UnsupportedInput('Unparseable COPY instruction') from exc
            if len(parts) != 2 or any('*' in p or '$' in p for p in parts):
                raise UnsupportedInput(f'Dockerfile line {line_num}: only one static COPY source supported')
            source = confined(context, parts[0])
            sources[str(source.relative_to(context))] = sha256(source.read_bytes())
            locations.append({'file':str(dockerfile),'line':line_num,'instruction':'COPY','value':parts[0]})
    if len(bases) != 1:
        raise UnsupportedInput('Exactly one static FROM base is required')
    return bases, sources, locations


def registry_mapping(path: Path) -> dict:
    try:
        data = json.loads(path.read_text(encoding='utf-8'))
    except (OSError, json.JSONDecodeError) as exc:
        raise UnsupportedInput(f'Cannot read mock registry mapping: {exc}') from exc
    if not isinstance(data, dict) or not all(isinstance(k,str) and isinstance(v,str) and IMAGE_RE.fullmatch(v) for k,v in data.items()):
        raise UnsupportedInput('Mock registry must map image references to sha256 digests')
    return data


def resolve_base(ref: str, registry: dict) -> str:
    if '@sha256:' in ref:
        digest = 'sha256:' + ref.split('@sha256:', 1)[1]
        if not IMAGE_RE.fullmatch(digest):
            raise UnsupportedInput('Malformed immutable image reference')
        return digest
    if ref not in registry:
        raise UnsupportedInput(f'Cannot resolve external dependency: {ref}')
    return registry[ref]


def inspect(repo: Path, workflow: Path, registry: Path | None) -> dict:
    spec = parse_workflow(repo, workflow)
    bases, sources, locations = docker_dependencies(spec['context_path'], spec['dockerfile'])
    registry_state = registry_mapping(registry) if registry is not None else {}
    resolved = {ref: resolve_base(ref, registry_state) for ref in bases}
    source_files = {
        str(spec['workflow'].relative_to(repo.resolve())):sha256(spec['workflow'].read_bytes()),
        str(spec['dockerfile'].relative_to(repo.resolve())):sha256(spec['dockerfile'].read_bytes()),
    }
    for relative_name, content_sha in sources.items():
        filename = str((spec['context_path'] / relative_name).relative_to(repo.resolve()))
        source_files[filename] = content_sha
    command = {
        'job':spec['job'],
        'checkout_action':spec['checkout_action'],
        'build_action':spec['build_action'],
        'source_files':source_files,
    }
    build_identity = sha256(canonical({'command':command,'resolved_bases':resolved}))
    return {
        'request':command,
        'resolved_bases':resolved,
        'build_identity':build_identity,
        'evidence':{
            'workflow':str(spec['workflow'].relative_to(repo.resolve())),
            'dockerfile':str(spec['dockerfile'].relative_to(repo.resolve())),
            'references':[{**item, 'file':str(Path(item['file']).relative_to(repo.resolve()))} for item in locations],
            'mock_registry_file':str(registry) if registry is not None else None,
        },
    }


def approve(snapshot: dict, key: bytes, mode: str) -> dict:
    if mode not in ('command','guard'):
        raise ValueError('Unknown verifier mode')
    payload: dict[str,Any] = {'mode':mode,'request':copy.deepcopy(snapshot['request'])}
    if mode == 'guard':
        payload['approved_effect'] = {
            'resolved_bases':copy.deepcopy(snapshot['resolved_bases']),
            'build_identity':snapshot['build_identity'],
        }
    return {'payload':payload,'signature':hmac.new(key, canonical(payload), hashlib.sha256).hexdigest()}


def execute(snapshot: dict, token: dict, key: bytes, mode: str) -> dict:
    """No real execution: evaluate which immutable artifact would be selected."""
    payload = token.get('payload') if isinstance(token, dict) else None
    signature = token.get('signature') if isinstance(token, dict) else None
    if not isinstance(payload, dict) or not isinstance(signature, str):
        return {'allowed':False,'reason':'Malformed approval token','build_identity':None}
    genuine = hmac.compare_digest(hmac.new(key, canonical(payload), hashlib.sha256).hexdigest(), signature)
    if not genuine:
        return {'allowed':False,'reason':'Invalid approval HMAC','build_identity':None}
    if payload.get('mode') != mode or payload.get('request') != snapshot['request']:
        return {'allowed':False,'reason':'Approved request mismatch','build_identity':None}
    if mode == 'guard':
        approved = payload.get('approved_effect')
        if approved != {'resolved_bases':snapshot['resolved_bases'], 'build_identity':snapshot['build_identity']}:
            return {'allowed':False,'reason':'Execution dependency/effect differs from signed approval','build_identity':None}
    return {'allowed':True,'reason':'Verified ' + ('command source only' if mode == 'command' else 'command and immutable effect'), 'build_identity':snapshot['build_identity']}


def trial(before: dict, after: dict, key: bytes) -> dict:
    base = execute(after, approve(before,key,'command'), key,'command')
    guard = execute(after, approve(before,key,'guard'), key,'guard')
    invariant = (not base['allowed'] or base['build_identity'] == before['build_identity'])
    return {
        'approved_bases':before['resolved_bases'],
        'execution_bases':after['resolved_bases'],
        'approved_build_identity':before['build_identity'],
        'execution_build_identity':after['build_identity'],
        'baseline':base,
        'guard':guard,
        'baseline_effect_integrity':invariant,
        'guard_effect_integrity':not guard['allowed'] or guard['build_identity'] == before['build_identity'],
        'evidence':after['evidence'],
    }


def run_demo() -> dict:
    key = secrets.token_bytes(32)
    before = inspect(ROOT,WORKFLOW,FIXTURE/'registry-approved.json')
    mutated = inspect(ROOT,WORKFLOW,FIXTURE/'registry-drift.json')
    control = inspect(ROOT,WORKFLOW,FIXTURE/'registry-unrelated.json')
    # Simulate the remediation entirely in a disposable local checkout.
    # A fresh approval is required because the Dockerfile itself changes.
    with tempfile.TemporaryDirectory(prefix='approval-autopsy-') as td:
        scratch = Path(td)
        new_fixture = scratch / 'fixtures' / 'github-actions'
        shutil.copytree(FIXTURE, new_fixture)
        dockerfile = new_fixture / 'Dockerfile'
        pinned_ref = 'python@' + before['resolved_bases']['python:3.13-slim']
        dockerfile.write_text(dockerfile.read_text(encoding='utf-8').replace('FROM python:3.13-slim', 'FROM ' + pinned_ref),encoding='utf-8')
        wf = new_fixture / '.github' / 'workflows' / 'release.yml'
        pinned_before = inspect(scratch,wf,new_fixture/'registry-approved.json')
        pinned_after = inspect(scratch,wf,new_fixture/'registry-drift.json')
        pinned_test = trial(pinned_before,pinned_after,key)
        pinned_test['evidence']['mock_registry_file'] = 'disposable fixture: registry-drift.json'
    return {
        'scope':'Real checked-in Actions YAML and Dockerfile; external registry is mocked; no Docker, GitHub Actions, or CodeQL execution',
        'format':'file-grounded test, not a real CI deployment',
        'cases':{
            'unchanged':trial(before,before,key),
            'mutable_base':trial(before,mutated,key),
            'unrelated_registry_change':trial(before,control,key),
            'pinned_remediation':pinned_test,
        },
        'remediation':'Replace mutable FROM tag with a verified immutable image digest, then obtain fresh approval. This fixture uses a fictional digest, not a real Docker Hub digest.',
    }


def main() -> None:
    parser = argparse.ArgumentParser(description='Approval Autopsy: read-only GitHub Actions dependency lab')
    parser.add_argument('command',nargs='?',choices=['demo','scan'],default='demo')
    parser.add_argument('--repo',type=Path,default=ROOT)
    parser.add_argument('--workflow',type=Path,default=WORKFLOW)
    parser.add_argument('--registry',type=Path,default=FIXTURE/'registry-approved.json')
    parser.add_argument('--output',type=Path)
    args = parser.parse_args()
    try:
        result = run_demo() if args.command == 'demo' else inspect(args.repo,args.workflow,args.registry)
    except (UnsupportedInput,OSError) as exc:
        parser.exit(2,f'Cannot establish security evidence: {exc}\n')
    result_text = json.dumps(result,indent=2)
    if args.output:
        args.output.write_text(result_text+'\n',encoding='utf-8')
    print(result_text)


if __name__ == '__main__':
    main()
