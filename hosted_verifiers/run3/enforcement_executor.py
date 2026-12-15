"""Trusted Buildx adapter for the original inert Dockerfile fixture."""
from __future__ import annotations

import io
import json
import os
import subprocess
import tarfile
import tempfile
import time
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

from .core import canonical
from .enforcement import Denied, sign
from .platform_lab import select_manifest, unique_object
from .workflow_lab import FIXTURE, IMAGE_RE, sha256

REPOSITORY = 'docker.io/library/python'
INDEX = 'sha256:e48f59cdba69a3cbd9ed2cf0f348d90d45a8d350d98134cf1070bc106ee9ed90'
OPERATION = 'build-inert-fixture'


def object_json(data: bytes) -> dict:
    obj = json.loads(data, object_pairs_hook=unique_object)
    if not isinstance(obj, dict):
        raise ValueError('Expected JSON object')
    return obj


class BuildxExecutor:
    def __init__(self, key, evidence_dir: Path, scratch: Path, *,
                 environment: dict, clock=time.time):
        self.key = key
        self.index = (evidence_dir / 'python-index.json').read_bytes()
        self.evidence_dir = evidence_dir
        self.scratch = scratch
        self.environment = environment.copy()
        self.clock = clock
        self.builder = 'default'
        self.context = {
            name: (FIXTURE / name).read_bytes() for name in ('Dockerfile', 'app.py')
        }
        self.invocations = 0

    def plan(self, platform: str) -> tuple[dict, dict[str, bytes], list[str]]:
        try:
            child = select_manifest(self.index, INDEX, platform)
            arch = platform.split('/')[1]
            manifest = (self.evidence_dir / f'python-{arch}.json').read_bytes()
            if sha256(manifest) != child:
                raise ValueError('Child manifest digest mismatch')
            config_bytes = (self.evidence_dir / f'config-{arch}.json').read_bytes()
            if sha256(config_bytes) != object_json(manifest)['config']['digest']:
                raise ValueError('Base config digest mismatch')
            config = object_json(config_bytes)
            if f"{config['os']}/{config['architecture']}" != platform:
                raise ValueError('Base config platform mismatch')
            source = self.context['Dockerfile']
            marker = b'FROM python:3.13-slim'
            if source.count(marker) != 1:
                raise ValueError('Unexpected source Dockerfile')
            files = {
                **self.context,
                'Dockerfile': source.replace(marker, f'FROM {REPOSITORY}@{child}'.encode()),
            }
            operation = {
                'name': OPERATION,
                'executor': 'local-buildx-executor',
                'builder': self.builder,
                'target': 'local-quarantine-to-release',
                'platform': platform,
                'repository': REPOSITORY,
                'index': INDEX,
                'manifest': child,
                'context': sha256(canonical({name: sha256(data) for name, data in files.items()})),
            }
            layers = config['rootfs']['diff_ids']
            if not isinstance(layers, list) or not layers or not all(
                isinstance(digest, str) and IMAGE_RE.fullmatch(digest) for digest in layers
            ):
                raise ValueError('Invalid base layer identities')
            return operation, files, layers
        except (OSError, TypeError, ValueError, KeyError) as exc:
            raise Denied(f'Executor could not resolve the build plan: {exc}') from exc

    def prepare(self, platform, challenge, nonce, now):
        plan = self.plan(platform)
        return plan, sign(self.key, 'dispatch', {
            'operation': plan[0], 'challenge': challenge, 'nonce': nonce,
            'issued': now, 'expires': now + 60,
        })

    def build(self, plan, challenge, nonce):
        operation, files, base_layers = plan
        with tempfile.TemporaryDirectory(dir=self.scratch, prefix='executor-') as path:
            root = Path(path)
            context = root / 'context'
            context.mkdir()
            for name, data in files.items():
                (context / name).write_bytes(data)
            metadata = root / 'metadata.json'
            archive = root / 'quarantine.tar'
            self.invocations += 1
            prefix = self.scratch / f'build-{self.invocations}'
            with prefix.with_suffix('.log').open('wb') as log:
                subprocess.run([
                    'docker', 'buildx', 'build', '--builder', self.builder,
                    '--platform', operation['platform'], '--progress', 'plain',
                    '--network', 'none', '--provenance=false',
                    '--output', f'type=docker,dest={archive}',
                    '--metadata-file', str(metadata), str(context),
                ], env=self.environment, stdout=log, stderr=subprocess.STDOUT,
                    check=True, timeout=240)
            provenance = metadata.read_bytes()
            artifact = archive.read_bytes()
            inspect_build(provenance, artifact, operation, base_layers)
            prefix.with_suffix('.json').write_bytes(provenance)
        now = int(self.clock())
        return artifact, sign(self.key, 'build', {
            'operation': operation, 'challenge': challenge, 'nonce': nonce,
            'artifact': sha256(artifact), 'metadata': sha256(provenance),
            'issued': now, 'expires': now + 60,
        })


def inspect_build(metadata: bytes, archive: bytes, operation: dict, base_layers: list) -> None:
    """Cross-check Buildx materials and the actual exported image configuration."""
    try:
        evidence = object_json(metadata)
        material, = evidence['buildx.build.provenance']['materials']
        uri = urlsplit(material['uri'])
        params = parse_qs(uri.query, strict_parsing=True)
        child = operation['manifest']
        if (uri.scheme != 'pkg' or uri.path != 'docker/python'
                or params.get('digest') != [child]
                or params.get('platform') != [operation['platform']]
                or 'sha256:' + material['digest']['sha256'] != child):
            raise ValueError('Build provenance does not identify the planned base and platform')
        with tarfile.open(fileobj=io.BytesIO(archive), mode='r:') as image:
            with image.extractfile('manifest.json') as stream:
                entry, = json.load(stream, object_pairs_hook=unique_object)
            with image.extractfile(entry['Config']) as stream:
                config_bytes = stream.read()
        config = object_json(config_bytes)
        if (sha256(config_bytes) != evidence['containerimage.config.digest']
                or f"{config['os']}/{config['architecture']}" != operation['platform']
                or config['rootfs']['diff_ids'][:len(base_layers)] != base_layers):
            raise ValueError('Exported image does not match the build platform and base layers')
    except (KeyError, TypeError, ValueError, OSError, AttributeError, tarfile.TarError) as exc:
        raise Denied(f'Cannot attest build output: {exc}') from exc
