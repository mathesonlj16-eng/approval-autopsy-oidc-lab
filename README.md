# Approval Autopsy — GitHub Actions OIDC Lab

[![Verifier tests](https://github.com/mathesonlj16-eng/approval-autopsy-oidc-lab/actions/workflows/tests.yml/badge.svg)](https://github.com/mathesonlj16-eng/approval-autopsy-oidc-lab/actions/workflows/tests.yml)
[![CodeQL](https://github.com/mathesonlj16-eng/approval-autopsy-oidc-lab/actions/workflows/codeql.yml/badge.svg)](https://github.com/mathesonlj16-eng/approval-autopsy-oidc-lab/actions/workflows/codeql.yml)
[![OpenSSF Scorecard](https://api.securityscorecards.dev/projects/github.com/mathesonlj16-eng/approval-autopsy-oidc-lab/badge)](https://scorecard.dev/viewer/?uri=github.com/mathesonlj16-eng/approval-autopsy-oidc-lab)
![Python](https://img.shields.io/badge/python-3-3776AB?logo=python&logoColor=white)
![GitHub Actions OIDC](https://img.shields.io/badge/GitHub%20Actions-OIDC-2088FF?logo=githubactions&logoColor=white)
![Lab runs](https://img.shields.io/badge/recorded%20lab%20runs-3%20passed-3fb950)
![Status](https://img.shields.io/badge/status-experimental%20lab-8b949e)

A small, public security-testing repository exploring how to verify **GitHub Actions job identity** before allowing a build or release operation.

This is an **experimental lab**, not a standalone product or production authorization service. The repository contains the test clients, JWT verification logic, and the hosted verifier source for Runs 2 and 3.

> **In one line:** a release service should prove *which repository, workflow, commit, run and role* is asking before it ships anything, and refuse everything else. Across three recorded runs, every attack case in this lab was refused and every legitimate request went through.

<p align="center">
  <img src="docs/images/run2-artifact-release.png" alt="Run 2 results: replayed tokens, reused approvals, substituted bytes, revoked approvals and re-run attempts are all blocked; the approved release is committed" width="820">
</p>

## Contents

- [Why this matters](#why-this-matters)
- [Government and defence relevance](#government-and-defence-relevance)
- [Threat model](#threat-model)
- [Results](#results)
- [Run the tests yourself](#run-the-tests-yourself)
- [How this repo protects itself](#how-this-repo-protects-itself)
- [Related security controls](#related-security-controls)
- [Code map](#code-map)
- [Scope and limitations](#scope-and-limitations)

## Why this matters

Build pipelines are a favourite target because whatever they release is trusted by everyone downstream.

- **SolarWinds (2020):** attackers changed the Orion build process, so a signed, official release carried a backdoor to thousands of customers.
- **Codecov (2021):** a tampered CI script copied secrets out of customers' pipelines.
- **tj-actions/changed-files (2025):** a compromised GitHub Action exposed CI secrets in workflow logs across many repositories.

The common thread is that a release system trusted *where a request seemed to come from* instead of proving it. This lab uses short-lived GitHub OIDC tokens instead of stored secrets, so there is no long-lived credential to steal, and checks every claim against a policy written in advance.

## Government and defence relevance

Software supply chain attacks are a national security problem, and governments have responded with rules for the software they buy. The lab relates to that work; it is not used by, or endorsed by, any government.

- **SolarWinds reached government networks.** The poisoned Orion update gave attackers access inside several US federal departments, which is why build integrity became a policy issue rather than only an engineering one.
- **US federal software rules.** Executive Order 14028 (2021) led to the NIST Secure Software Development Framework, and software suppliers to US federal agencies now sign CISA's Secure Software Development Attestation, which is based on it. Protecting build environments and verifying releases are among the practices it covers.
- **Canadian defence suppliers.** The Canadian Program for Cyber Security Certification (CPCSC) uses ITSP.10.171, Canada's version of NIST SP 800-171. Its identification and authentication requirements, including replay-resistant authentication, are the same ideas this lab tests for machine identities in CI.
- **Two-person integrity.** Military and intelligence systems often require two separate parties to act before something sensitive happens. The lab applies the same idea to releases: the build job cannot release, the release job must come from a separately pinned workflow, and a human approval works once for one exact artifact and run.

## Threat model

```mermaid
flowchart LR
    subgraph GH["GitHub Actions run"]
        B["build job"]
        R["release job<br/>(pinned reusable workflow)"]
    end
    I["GitHub OIDC issuer<br/>(signs short-lived tokens)"]
    V["Verifier<br/>(hosted lab service)"]
    S[("Release store")]

    B -- "token, audience = build" --> I
    R -- "token, audience = release" --> I
    B -- "bearer + stage artifact" --> V
    R -- "bearer + release request" --> V
    V -- "fetch signing keys" --> I
    V -- "commit only if every check passes" --> S
```

**Trust boundary.** The verifier trusts only two things: GitHub's signing keys and a claim policy the operator writes in advance. It does not trust anything the workflow says about itself. Everything arriving from the runner (the token, the request body, the artifact bytes) is untrusted until checked.

**Attacker assumptions.** The lab models someone who can run or re-run workflows, obtain a valid token for a job they control, capture and resend a token or approval, request a token for the wrong audience, or swap the artifact between staging and release. It does not model a compromise of GitHub itself or of the verifier host.

**What the verifier checks** ([`oidc_verifier.py`](oidc_verifier.py)):

| Check | Stops |
| --- | --- |
| RS256 signature against GitHub's published keys, issuer and discovery data pinned | Forged or self-signed tokens |
| Exact audience, different for build and release | A build token being used to release |
| Release separated from build by an environment or a reusable workflow pinned by ref **and** SHA | Matching audience alone being enough |
| Pinned repository, repository ID, owner ID, workflow ref and SHA, event and branch | Tokens from forks, renamed repos or edited workflows |
| `sub` claim rebuilt from pinned values and compared exactly | Subject confusion between repos or branches |
| Required timestamps and token ID | Replayed tokens (enforced by the hosted service) |

## Results

Every row below comes from this repository's own GitHub Actions logs. The images are drawn from the decision lines in those logs (GitHub requires sign-in to view raw logs, so they are reproduced here). No bearer tokens appear in the logs; the clients print only the case name and decision.

### Run 1 — direct identity checks

[Run 43636344281](https://github.com/mathesonlj16-eng/approval-autopsy-oidc-lab/actions/runs/43636344281), 14 Nov 2026. This run used `oidc_probe.py` and the verifier in this repo, through the workflow version at commit `724d1d2`. The current workflows call the hosted clients instead.

<img src="docs/images/run1-identity-checks.png" alt="Run 1: genuine build and release tokens accepted; cross-role, wrong-audience and policy-mismatch cases denied" width="820">

| Case | Expected | Recorded |
| --- | --- | --- |
| Genuine build token | Accepted | Accepted |
| Genuine release token from pinned reusable workflow | Accepted | Accepted |
| Build job's token presented for the release role | Denied | Denied |
| Wrong audience (build and release) | Denied | Denied |
| Policy expects a different repository ID | Denied | Denied |
| Policy expects a different workflow SHA | Denied | Denied |
| Policy expects a different environment | Denied | Denied |

### Run 2 — disposable artifact release

[Run 43640594857](https://github.com/mathesonlj16-eng/approval-autopsy-oidc-lab/actions/runs/43640594857), 14 Nov 2026, client [`phase7_client.py`](phase7_client.py), hosted verifier. Results image at the top of this page.

<img src="docs/images/run2-github-actions.png" alt="GitHub Actions run summary: build and release-identity jobs both succeeded" width="820">

| Case | Expected | Recorded |
| --- | --- | --- |
| Request with no bearer token | Refused | 401 |
| Build job calls the internal storage route directly | Unknown operation | 404 |
| Build job uses a release-audience token | Identity denied | 403 |
| Stage approved, to-be-revoked and substituted artifacts | Staged | 200 (×3) |
| Release the approved bytes | Committed | 200 |
| Replay the same bearer token | JWT replay | 409 |
| Reuse the approval with a fresh token | Approval consumed | 409 |
| Release substituted bytes | Artifact mismatch | 403 |
| Release after the operator revoked the approval | Revoked | 403 |
| Re-run (attempt 2) presents the attempt-1 approval | Run attempt mismatch | 403 |

### Run 3 — approval adapter

[Run 43663499945](https://github.com/mathesonlj16-eng/approval-autopsy-oidc-lab/actions/runs/43663499945), 15 Nov 2026, client [`alpha-live-client.py`](alpha-live-client.py), hosted verifier.

<img src="docs/images/run3-approval-adapter.png" alt="Run 3: revoked, substituted, forged, mismatched, replayed and re-run releases denied; one of two concurrent releases accepted" width="820">

| Case | Expected | Recorded |
| --- | --- | --- |
| Create, consume and start five approvals (setup) | Accepted | 200 (×15) |
| Build job calls the storage route directly | Unknown operation | 404 |
| Build job tries to publish with its own token | Authorization denied | 403 |
| Release a revoked approval | Authorization denied | 403 |
| Release a substituted artifact | Attestation denied | 403 |
| Release with a forged attestation | Attestation denied | 403 |
| Release a mismatched approval | Authorization denied | 403 |
| Two concurrent releases of the same approval | One wins, one denied | 200 and 403 |
| Replay the approval after release | Authorization denied | 403 |
| Re-run (attempt 2) releases the attempt-1 approval | Authorization denied | 403 |

### Not recorded here

- A distinct "changed workflow file" case has no separate run log in this repository. The closest recorded checks are the workflow SHA mismatch (run 1) and the re-run attempt cases (runs 2 and 3).
- Review the [Run 2 verifier](hosted_verifiers/run2.py) and the [Run 3 gateway](hosted_verifiers/run3/ci_gateway.py) and [authorization adapter](hosted_verifiers/run3/ci.py) alongside the recorded results.

## Run the tests yourself

The verifier in this repo can be checked on any machine, with no GitHub runner, network access or secrets. The tests mint tokens locally with a throwaway RSA key and the verifier's offline issuer, then try 29 cases: genuine build and release tokens, the attack cases above, and unsafe policies the verifier must refuse before trusting any token.

```bash
python -m pip install -r requirements-dev.txt
python -m pytest -v
```

| Group | Examples |
| --- | --- |
| Accepted | Genuine build token, genuine release token from the pinned reusable workflow, legacy subject format |
| Denied tokens | Build token used for release, wrong audience, other repository or owner ID, edited workflow, other branch, `pull_request` event, release workflow at another SHA, tampered subject, wrong issuer, expired, missing token ID, bad run attempt, workflow from a fork, another key with the same key ID, unknown key, non-RS256 algorithm |
| Refused policies | Same audience for build and release, no environment or reusable-workflow separation, reusable workflow pinned without a SHA, two trust sources at once |

Each denied case is checked against the verifier's specific reason, so a test can't pass by failing for the wrong reason. The [Verifier tests](.github/workflows/tests.yml) workflow runs them on every push and pull request.

These tests cover `oidc_verifier.py` only. Replay, approval and artifact checks (runs 2 and 3) happen in the hosted verifier, which is not in this repo.

## How this repo protects itself

A repo about build identity should hold itself to the same standard.

| Practice | How it's done here |
| --- | --- |
| Least-privilege workflows | Every workflow starts from `permissions: {}` and grants each job only what it needs. |
| Pinned dependencies | Third-party actions are pinned to full commit SHAs; Python packages are pinned to exact versions. |
| Code scanning | [CodeQL](.github/workflows/codeql.yml) scans the Python code and the workflows themselves on every push, pull request and week. |
| Public security score | [OpenSSF Scorecard](.github/workflows/scorecard.yml) grades the repo's practices and publishes the result behind the badge above. |
| Signed releases | Tagging a version runs the [Signed release](.github/workflows/release.yml) workflow: it runs the tests, builds a source archive and signs SLSA build provenance for it with the workflow's own OIDC identity. |
| Updates and reports | Dependabot checks pinned packages and actions monthly; [SECURITY.md](SECURITY.md) says how to report a weakness privately. |

To check that a release archive came from this repo's release workflow and was not changed afterwards:

```bash
gh attestation verify approval-autopsy-oidc-lab-v1.0.0.tar.gz \
  --repo mathesonlj16-eng/approval-autopsy-oidc-lab \
  --signer-workflow mathesonlj16-eng/approval-autopsy-oidc-lab/.github/workflows/release.yml
```

This is the same idea the lab tests, applied to the lab itself: the signature names the repository, workflow and commit that built the file.

## Related security controls

The lab is a learning exercise and claims no compliance. It relates to these recognised practices:

| Framework | Related items |
| --- | --- |
| NIST SSDF (SP 800-218) | PO.5 secure build environments · PS.1 protect code from tampering · PS.2 verify release integrity |
| SLSA | Verifying which build platform and workflow produced an artifact. The lab checks build identity at release time, and this repo's own releases carry signed SLSA build provenance. |
| OWASP Top 10 CI/CD Security Risks | CICD-SEC-2 identity and access management · CICD-SEC-5 pipeline-based access controls · CICD-SEC-6 credential hygiene · CICD-SEC-9 artifact integrity validation |
| NIST SP 800-171 Rev 3 / Canada's ITSP.10.171 | 03.05.01 and 03.05.02 identify and authenticate users, processes and devices · 03.05.04 replay-resistant authentication |

The [hosted verifier tests](tests/test_hosted_verifiers.py) use temporary SQLite ledgers to check Run 2 JWT replay and single-use approval, and Run 3 concurrent release and approval reuse. They supply synthetic identity and attestation results at the verifier boundaries. The recorded Actions runs exercised the hosted integration.

## Code map

| File | Purpose |
| --- | --- |
| [`oidc_verifier.py`](oidc_verifier.py) | JWT validation and claim-policy checks |
| [`oidc_probe.py`](oidc_probe.py) | GitHub Actions token requests and negative identity tests |
| [`alpha-live-client.py`](alpha-live-client.py) | Hosted lab client for approval and authorization cases |
| [`phase7_client.py`](phase7_client.py) | Disposable-artifact release, replay and substitution test cases |
| [`tests/`](tests/) | Offline tests for the verifier |
| [`.github/workflows/`](.github/workflows/) | GitHub Actions lab workflows, plus tests, CodeQL, Scorecard and signed release |
| [`SECURITY.md`](SECURITY.md) | How to report a weakness privately |
| [`docs/images/`](docs/images/) | Result images drawn from the recorded run logs |

## Scope and limitations

- Successful tests are evidence for the specific lab conditions, **not proof of general production security**.
- Each live scenario was run once. The offline tests cover the verifier in this repo; the hosted verifier is not in this repository and has no tests here.
- The hosted verifier and disposable endpoints are not provided as a reusable service by this repository.
- No private credentials or live authorization tokens should be committed or included in screenshots or logs.
- The scripts are designed for controlled experiments in authorized GitHub Actions environments, not an unauthenticated local demo.

Related work: [AgencyFlow AI](https://github.com/mathesonlj16-eng/AgencyFlow-AI) · [Notice Atlas](https://github.com/mathesonlj16-eng/notice-atlas-demo)
