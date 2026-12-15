"""Offline tests for oidc_verifier.verify_token.

Tokens are minted locally with a throwaway RSA key and the verifier's offline
issuer, so the tests need no GitHub runner, network access or secrets.
"""
import json
import time
from copy import deepcopy

import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import rsa
from jwt.algorithms import RSAAlgorithm

from oidc_verifier import OFFLINE, Denied, verify_token

OWNER, OWNER_ID = 'example-owner', '1001'
REPO, REPO_ID = 'example-repo', '2002'
REPOSITORY = f'{OWNER}/{REPO}'
CALLER = f'{REPOSITORY}/.github/workflows/lab.yml@refs/heads/main'
RELEASE_WORKFLOW = f'{REPOSITORY}/.github/workflows/release.yml@refs/heads/main'
SHA = 'a' * 40
RELEASE_SHA = 'b' * 40


def make_key(kid):
    private = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    public = RSAAlgorithm.to_jwk(private.public_key(), as_dict=True)
    public.update(kid=kid, alg='RS256', use='sig')
    return private, public


SIGNING_KEY, PUBLIC_JWK = make_key('lab-key')
ATTACKER_KEY, _ = make_key('lab-key')  # same kid, different key
KEYS = {'keys': [PUBLIC_JWK]}


def base_policy():
    shared = {
        'repository': REPOSITORY, 'repository_id': REPO_ID, 'repository_owner_id': OWNER_ID,
        'workflow_ref': CALLER, 'workflow_sha': SHA, 'event_name': 'workflow_dispatch',
        'ref': 'refs/heads/main', 'subject_format': 'immutable',
    }
    return {
        'build': {**shared, 'audience': 'approval-autopsy-build'},
        'release': {**shared, 'audience': 'approval-autopsy-release',
                    'job_workflow_ref': RELEASE_WORKFLOW, 'job_workflow_sha': RELEASE_SHA},
    }


def claims_for(role, **overrides):
    now = int(time.time())
    claims = {
        'iss': OFFLINE, 'aud': base_policy()[role]['audience'],
        'iat': now, 'nbf': now, 'exp': now + 300, 'jti': f'jti-{role}-{now}',
        'sub': f'repo:{OWNER}@{OWNER_ID}/{REPO}@{REPO_ID}:ref:refs/heads/main',
        'repository': REPOSITORY, 'repository_id': REPO_ID, 'repository_owner_id': OWNER_ID,
        'workflow_ref': CALLER, 'workflow_sha': SHA, 'event_name': 'workflow_dispatch',
        'ref': 'refs/heads/main', 'sha': SHA, 'run_id': '123', 'run_attempt': '1',
        # A direct job repeats the caller workflow in its job claims.
        'job_workflow_ref': CALLER, 'job_workflow_sha': SHA,
    }
    if role == 'release':
        claims.update(job_workflow_ref=RELEASE_WORKFLOW, job_workflow_sha=RELEASE_SHA)
    claims.update(overrides)
    return {k: v for k, v in claims.items() if v is not None}


def mint(claims, key=SIGNING_KEY, headers=None):
    return jwt.encode(claims, key, algorithm='RS256', headers={'kid': 'lab-key', **(headers or {})})


def verify(token, role, policy=None):
    return verify_token(token, policy or base_policy(), role, offline_keys=KEYS)


# Genuine tokens are accepted ------------------------------------------------

@pytest.mark.parametrize('role', ['build', 'release'])
def test_genuine_token_is_accepted(role):
    result = verify(mint(claims_for(role)), role)
    assert result['role'] == role
    assert result['run']['run_attempt'] == '1'


def test_token_id_is_returned_for_replay_tracking():
    claims = claims_for('release')
    result = verify(mint(claims), 'release')
    assert result['token_id'] == f"{OFFLINE}:{claims['jti']}"


def test_legacy_subject_format_is_accepted_when_policy_says_so():
    policy = base_policy()
    policy['build']['subject_format'] = 'legacy'
    token = mint(claims_for('build', sub=f'repo:{REPOSITORY}:ref:refs/heads/main'))
    assert verify(token, 'build', policy)['role'] == 'build'


# Attacks and misconfigurations are denied -----------------------------------

DENIED = {
    'build token presented for release': ('build', 'release', {}, 'Audience'),
    'wrong audience': ('build', 'build', {'aud': 'approval-autopsy-wrong'}, 'Audience'),
    'other repository ID': ('build', 'build', {'repository_id': '9999'}, 'context mismatch'),
    'other owner ID': ('build', 'build', {'repository_owner_id': '9999'}, 'context mismatch'),
    'edited caller workflow (different SHA)': ('build', 'build', {'workflow_sha': 'c' * 40}, 'context mismatch'),
    'other branch': ('build', 'build', {'ref': 'refs/heads/attacker'}, 'context mismatch'),
    'pull_request event': ('build', 'build', {'event_name': 'pull_request'}, 'context mismatch'),
    'release workflow at another SHA': ('release', 'release', {'job_workflow_sha': 'c' * 40}, 'job_workflow_sha'),
    'release from the build workflow itself': ('build', 'release', {'aud': 'approval-autopsy-release'}, 'job_workflow_ref'),
    'unexpected environment claim': ('build', 'build', {'environment': 'production'}, 'environment'),
    'tampered subject': ('build', 'build', {'sub': f'repo:{OWNER}/{REPO}:ref:refs/heads/main'}, 'subject mismatch'),
    'wrong issuer': ('build', 'build', {'iss': 'https://token.actions.githubusercontent.com'}, 'issuer'),
    'expired token': ('build', 'build', {'exp': int(time.time()) - 60}, 'expired'),
    'missing token ID': ('build', 'build', {'jti': None}, 'jti'),
    'malformed run attempt': ('build', 'build', {'run_attempt': '0'}, 'run_attempt'),
}


@pytest.mark.parametrize('case', sorted(DENIED))
def test_attack_case_is_denied(case):
    minted_as, presented_as, overrides, reason = DENIED[case]
    with pytest.raises(Denied, match=reason):
        verify(mint(claims_for(minted_as, **overrides)), presented_as)


def test_workflow_from_another_repository_is_denied():
    foreign = 'attacker/fork/.github/workflows/lab.yml@refs/heads/main'
    policy = base_policy()
    policy['build']['workflow_ref'] = foreign
    token = mint(claims_for('build', workflow_ref=foreign, job_workflow_ref=foreign))
    with pytest.raises(Denied, match='another repository'):
        verify(token, 'build', policy)


def test_signature_from_another_key_with_same_kid_is_denied():
    with pytest.raises(Denied):
        verify(mint(claims_for('build'), key=ATTACKER_KEY), 'build')


def test_unknown_signing_key_is_denied():
    token = jwt.encode(claims_for('build'), SIGNING_KEY, algorithm='RS256', headers={'kid': 'other'})
    with pytest.raises(Denied, match='Unknown or ambiguous'):
        verify(token, 'build')


def test_non_rs256_algorithm_is_denied():
    token = jwt.encode(claims_for('build'), 'a-shared-secret-that-is-at-least-32-bytes', algorithm='HS256', headers={'kid': 'lab-key'})
    with pytest.raises(Denied, match='algorithm'):
        verify(token, 'build')


def test_garbage_token_is_denied():
    with pytest.raises(Denied):
        verify('not-a-jwt', 'build')


# Unsafe policies are refused before any token is trusted --------------------

def test_policy_with_same_audience_for_build_and_release_is_refused():
    policy = base_policy()
    policy['release']['audience'] = policy['build']['audience']
    with pytest.raises(Denied, match='distinct audience'):
        verify(mint(claims_for('build')), 'build', policy)


def test_policy_without_environment_or_reusable_workflow_separation_is_refused():
    policy = base_policy()
    del policy['release']['job_workflow_ref'], policy['release']['job_workflow_sha']
    with pytest.raises(Denied, match='distinct audience'):
        verify(mint(claims_for('build')), 'build', policy)


def test_reusable_workflow_pinned_without_sha_is_refused():
    policy = base_policy()
    policy['release']['environment'] = 'release'
    policy['release']['job_workflow_sha'] = ''
    with pytest.raises(Denied, match='pin both ref and SHA'):
        verify(mint(claims_for('release')), 'release', policy)


def test_choosing_two_trust_sources_is_refused():
    with pytest.raises(Denied, match='one OIDC trust source'):
        verify_token(mint(claims_for('build')), base_policy(), 'build',
                     offline_keys=KEYS, github_jwks=KEYS)


def test_policy_is_not_modified():
    policy = base_policy()
    before = json.dumps(policy, sort_keys=True)
    verify(mint(claims_for('build')), 'build', deepcopy(policy))
    assert json.dumps(policy, sort_keys=True) == before
