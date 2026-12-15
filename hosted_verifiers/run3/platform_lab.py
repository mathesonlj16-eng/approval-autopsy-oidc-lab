"""Compare a signed platform-specific approval against executor evidence."""
from __future__ import annotations

import argparse
import copy
import json
import secrets
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

from .core import canonical
from .workflow_lab import IMAGE_RE, UnsupportedInput, approve, execute, inspect, sha256, trial

INDEX_TYPES = (
    'application/vnd.oci.image.index.v1+json',
    'application/vnd.docker.distribution.manifest.list.v2+json',
)
MANIFEST_TYPES = (
    'application/vnd.oci.image.manifest.v1+json',
    'application/vnd.docker.distribution.manifest.v2+json',
)
PLATFORMS = {'linux/amd64', 'linux/arm64'}


def unique_object(pairs: list[tuple]) -> dict:
    result = dict(pairs)
    if len(result) != len(pairs):
        raise UnsupportedInput('Duplicate index JSON key')
    return result


def select_manifest(index_bytes: bytes, pinned_digest: str, platform: str) -> str:
    if platform not in PLATFORMS:
        raise UnsupportedInput(f'Unsupported build platform: {platform}')
    if sha256(index_bytes) != pinned_digest:
        raise UnsupportedInput('Image index bytes do not match the pinned digest')
    try:
        index = json.loads(index_bytes, object_pairs_hook=unique_object)
    except (json.JSONDecodeError, UnicodeError) as exc:
        raise UnsupportedInput('Invalid image index JSON') from exc
    if (not isinstance(index, dict) or index.get('schemaVersion') != 2
            or index.get('mediaType') not in INDEX_TYPES
            or not isinstance(index.get('manifests'), list)):
        raise UnsupportedInput('Expected a supported image index')
    os_name, arch = platform.split('/')
    matches = []
    for descriptor in index['manifests']:
        if not isinstance(descriptor, dict):
            raise UnsupportedInput('Malformed manifest descriptor')
        target = descriptor.get('platform')
        if not isinstance(target, dict):
            raise UnsupportedInput('Manifest descriptor lacks platform evidence')
        if target.get('os') == os_name and target.get('architecture') == arch:
            matches.append(descriptor)
    if len(matches) != 1:
        raise UnsupportedInput(f'Expected exactly one manifest for {platform}')
    selected = matches[0]
    digest = selected.get('digest')
    variant = selected['platform'].get('variant', '')
    if (selected.get('mediaType') not in MANIFEST_TYPES
            or variant not in (('', 'v8') if arch == 'arm64' else ('',))
            or not isinstance(digest, str) or not IMAGE_RE.fullmatch(digest)):
        raise UnsupportedInput('Unsupported platform manifest descriptor')
    return digest


def bind_platform(snapshot: dict, index_bytes: bytes, platform: str,
                  manifest_bytes: bytes) -> dict:
    """Bind externally supplied platform and manifest evidence to the effect."""
    ref, pinned_digest = next(iter(snapshot['resolved_bases'].items()))
    if '@' not in ref:
        raise UnsupportedInput('This experiment requires a digest-pinned image index')
    digest = select_manifest(index_bytes, pinned_digest, platform)
    if sha256(manifest_bytes) != digest:
        raise UnsupportedInput('Manifest bytes do not match the selected platform descriptor')
    bound = copy.deepcopy(snapshot)
    effect = {
        'index': pinned_digest,
        'platform': platform,
        'manifest': digest,
    }
    bound['build_identity'] = sha256(canonical({
        'original_identity': snapshot['build_identity'],
        'platform_effect': effect,
    }))
    bound['evidence']['platform_effect'] = effect
    return bound


def verify_build_metadata(metadata: dict, effect: dict) -> None:
    """Correlate one trusted Buildx material record with the resolved index."""
    try:
        materials = metadata['buildx.build.provenance']['materials']
        if not isinstance(materials, list) or len(materials) != 1:
            raise ValueError('Expected one base image material')
        material = materials[0]
        uri = urlsplit(material['uri'])
        params = parse_qs(uri.query, strict_parsing=True)
        digest = 'sha256:' + material['digest']['sha256']
    except (KeyError, TypeError, ValueError, AttributeError) as exc:
        raise UnsupportedInput('Missing or malformed Buildx material evidence') from exc
    if (uri.scheme != 'pkg' or uri.path != 'docker/python'
            or digest != effect['index'] or params.get('digest') != [digest]
            or params.get('platform') != [effect['platform']]):
        raise UnsupportedInput('Buildx material disagrees with the resolved index or platform')


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--repo', required=True, type=Path)
    parser.add_argument('--workflow', required=True, type=Path)
    parser.add_argument('--index', required=True, type=Path)
    parser.add_argument('--approved-platform', required=True)
    parser.add_argument('--approved-manifest', required=True, type=Path)
    parser.add_argument('--execution-platform', required=True)
    parser.add_argument('--execution-manifest', required=True, type=Path)
    parser.add_argument('--execution-metadata', type=Path,
                        help='Correlate trusted local Buildx metadata for this Python fixture')
    args = parser.parse_args()
    try:
        original = inspect(args.repo, args.workflow, None)
        index = args.index.read_bytes()
        before = bind_platform(original, index, args.approved_platform,
                               args.approved_manifest.read_bytes())
        after = bind_platform(original, index, args.execution_platform,
                              args.execution_manifest.read_bytes())
        if args.execution_metadata:
            metadata = json.loads(args.execution_metadata.read_bytes(), object_pairs_hook=unique_object)
            verify_build_metadata(metadata, after['evidence']['platform_effect'])
    except (UnsupportedInput, OSError, json.JSONDecodeError, UnicodeError) as exc:
        parser.exit(2, f'Cannot establish security evidence: {exc}\n')
    key = secrets.token_bytes(32)
    result = {
        'approved_platform_effect': before['evidence']['platform_effect'],
        'execution_platform_effect': after['evidence']['platform_effect'],
        'execution_metadata_checked': args.execution_metadata is not None,
        'index_only_guard': execute(original, approve(original, key, 'guard'), key, 'guard'),
        'platform_bound_comparison': trial(before, after, key),
    }
    print(json.dumps(result, indent=2))


if __name__ == '__main__':
    main()
