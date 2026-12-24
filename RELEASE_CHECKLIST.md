# Release checklist

## v0.7.0

Release branch: `release/v0.7.0`, cut from `main` after PR 81. Scope:
everything after `v0.6.0`: the 2026-12-13 security review fixes (PR 72), the
live gaps closed in GovCloud (PR 79), the `bedrock-mantle` model allow-list
(PR 81), CI and docs changes and dependency bumps. The release commit
changes docs and one statement of the permissions boundary (below).

### Decisions

- **Version 0.7.0, not 0.6.1.** New inputs
  (`allowed_bedrock_mantle_model_patterns`, `protected_role_name_prefixes`,
  `sagemaker_lifecycle_config_admin_role_arns`), a renamed Lambda role, and
  statements that deny calls v0.6.0 allowed.
- **The mantle allow-list is off by default in Terraform**, so an upgrade
  does not cut off teams already using that endpoint. The standalone JSON
  always includes it.
- **Boundary change in the release commit.** The first Access Analyzer run
  reported `IAM_PERMISSIONS_MANAGEMENT_WITH_STAR_IN_RESOURCE` on the
  permissions boundary, in both partitions. AWS added that check after
  v0.6.0: the released v0.6.0 boundary now gets it too. The five actions it
  names moved from the broad Allow to one scoped to the delegated path, which
  the Deny statements already enforced, so the outcome for callers is the same.
- **Reviews**: Codex reviewed PR 79's code (two findings fixed, one
  overruled: the probe empties log buckets its own stack creates) and the
  boundary change above (no defects). PR 81 had a Claude review only.

### Checks

Run on the release branch (`main` at `602724e` plus the release commit) from
a clean worktree and a fresh venv, on Windows 11, Terraform 1.16.6.

| # | Check | Expected | Status | Evidence / blocker |
|---|---|---|---|---|
| 1 | `pip install --require-hashes -r requirements-dev.txt` | installs | PASS | fresh venv |
| 2 | `terraform fmt -check -recursive` | no diff | PASS | `scripts/check.sh terraform` |
| 3 | `terraform validate` on every module, example, the render fixture and the three GovCloud proof stacks | all valid | PASS | |
| 4 | `terraform test` on every module with a suite | all pass | PASS (1.16.6); 1.9.8 in CI | 153 of 153 across 11 modules (v0.6.0: 142) |
| 5 | `ruff check .`, `ruff format --check .` | clean | PASS | |
| 6 | `pytest -q` | all pass | PASS | 632 passed (v0.6.0: 543) |
| 7 | IAM Access Analyzer, `aws` | 0 blocking | PASS | 2026-12-23, us-east-1, read-only role: default and all-options renders, plus the 7 standalone AI/ML SCPs (0 findings each). Only the known `data-and-compute` [all options] WARNING (R9) and 2 suggestions remain |
| 8 | IAM Access Analyzer, `aws-us-gov` | 0 blocking | PASS | 2026-12-23, us-gov-west-1, read-only role: same result as row 7 |
| 9 | Live probes in GovCloud | as documented | PASS | run 5: 69 of 69 probes, 6 of 6 read-backs, 19 of 19 module checks ([docs/PROOF.md](docs/PROOF.md#run-5-2026-12-23-bedrock-api-keys-and-the-lambda-modules-in-govcloud)); stacks destroyed |
| 10 | Live probes of the `bedrock-mantle` model allow-list, finding suppression and snapshot lock denies | as documented | NOT RUN | offline tests only; README and PROOF.md say so |
| 11 | CI green on the release PR | all green | PASS | PR 82 head `1c957b7`: all 11 checks green |
| 12 | Merge, tag `v0.7.0`, GitHub release | released | PASS | owner approved 2026-12-23. PR 82 squash-merged as `6a1ef9e`; CI, Security Scan, CodeQL and Scorecard green on it; tag `v0.7.0` on `6a1ef9e`, [GitHub release](https://github.com/DustyStudy/aws-org-guardrails/releases/tag/v0.7.0) published 2026-12-23 23:35 UTC |

### Residual risks carried forward

R1-R12 and S1-S2, unchanged. New for v0.7.0: AWS does not document what
`bedrock-mantle:Model` holds for fine-tuned or customized models, so the
mantle allow-list may deny those calls.

### AWS resources created for this release

None beyond run 5's proof stacks, destroyed on 2026-12-23 (state empty).

## v0.6.0

Release branch: `release/v0.6.0`, cut from `main` at `654f679` (PR 67, the
GovCloud live test). Scope: everything after `v0.5.0`: PR 65 (gateway base
image digest pin) and PR 67 (GovCloud fixes, docs and proof tooling). The
release commit changes only README, CHANGELOG and this file.

### Decisions

- **Version 0.6.0, not 0.5.1.** New inputs (`reserved_concurrent_executions`,
  `iam_role_path`, `permissions_boundary_arn`) and stricter validation that
  rejects values v0.5.0 accepted: `reserved_concurrent_executions = 0`,
  `name_prefix` over 34 characters in `bedrock-logging-enforcement`, and
  `bedrock-cost-guardrails` in `aws-us-gov`.
- **SCP and boundary renders are unchanged from v0.5.0** (only comments and
  the plan-time validations changed), so the `aws` Access Analyzer result
  (v0.5.0 row 10) still applies; `aws-us-gov` was run on this code.
- **Reviews**: three Claude reviewers per fix group, then a Codex review and
  one Codex confirm pass on PR 67. Every Codex finding was fixed or
  qualified in PR 67 before merge.

### Checks

Final verification ran on `654f679` from a fresh `git clone` and a fresh
venv installed with `pip install --require-hashes -r requirements-dev.txt`,
on Windows 11, Terraform 1.16.6.

| # | Check | Expected | Status | Evidence / blocker |
|---|---|---|---|---|
| 1 | `pip install --require-hashes -r requirements-dev.txt` | installs | PASS | fresh venv on `654f679` |
| 2 | `terraform fmt -check -recursive` | no diff | PASS | `654f679` |
| 3 | `terraform validate` on every module, example, the render fixture and `proof/govcloud` | 15 of 15 | PASS | `654f679` |
| 4 | `terraform test` on every module with a suite | all pass | PASS (1.16.6); 1.9.8 in CI | `654f679`: 142 of 142 across 11 modules (v0.5.0: 121) |
| 5 | `ruff check .`, `ruff format --check .` | clean | PASS | `654f679` |
| 6 | `pytest -q` | all pass | PASS | `654f679`: 543 passed (v0.5.0: 507) |
| 7 | CI green on PR 67's head and on `main` after merge | all green | PASS | PR 67 head `c9f333f`: all 11 checks green |
| 8 | IAM Access Analyzer, `aws` | 0 blocking | PASS (carried) | renders unchanged since v0.5.0 row 10 |
| 9 | IAM Access Analyzer, `aws-us-gov` | 0 blocking | PASS | 2026-12-07, us-gov-west-1; see v0.5.0 row 11 |
| 10 | Live probes in GovCloud | as documented | PASS | run 4: 61 of 61 probes, 6 of 6 read-backs ([docs/PROOF.md](docs/PROOF.md#run-4-2026-12-07-govcloud)); stack destroyed |
| 11 | Live delivery of the failure alarms; Lambda modules in GovCloud | as documented | NOT RUN | detective modules not deployed; README says so |
| 12 | CI green on the release PR | all green | PASS | PR 68 head `9620f12`: every check green |
| 13 | Merge, tag `v0.6.0`, GitHub release | released | PASS | owner approved 2026-12-07. PR 68 squash-merged as `97e1242`; Security Scan and CodeQL green on it; tag `v0.6.0` on `97e1242`, [GitHub release](https://github.com/DustyStudy/aws-org-guardrails/releases/tag/v0.6.0) published 2026-12-07 15:59 UTC |

### Residual risks carried forward

R1-R12 and S1-S2, unchanged. New for v0.6.0: Bedrock model access was not
enabled in the GovCloud test account, so a successful GovCloud inference
call was not observed (the policies were shown to allow it).

### AWS resources created for this release

None beyond run 4's proof stack, which the owner destroyed on 2026-12-07
(state empty, sandbox account back to `FullAWSAccess` only).

## v0.5.0

Release branch: `release/v0.5.0`, cut from `main` at `1026165` (one commit
after the `v0.4.0` tag, `b545ca9`). Code release candidate: `47229af`; the
commit after it changes only the README, CHANGELOG and this file. Scope:
the two open Dependabot PRs (#56 pip, #62 GitHub Actions), and every bug and
vulnerability found by the baseline run and the three reviews below.

Release criteria, supported environments and status values are the same as
for v0.4.0 (below), plus Windows as a development environment: the owner
develops there and the README's install command must work on it.

### Decisions

- **Version 0.5.0, not 0.4.1.** B9 and B10 make the permissions boundary
  deny more by default: a bounded pipeline that changes policies on an
  unbounded role under the delegated path, or sets the account password
  policy, stops working. Pre-1.0, a minor bump signals that, as for v0.4.0.
- **Dependabot PRs merged into the release branch** rather than separately:
  green, SHA- and hash-pinned, and the B1 fix touches the same lock. Merging
  the release PR closes both.
- **B4/B16: two alarms per Lambda module.** `Errors` catches any failed
  attempt, including a lost alert after a successful fix (the retry then
  succeeds and never reaches the DLQ); the DLQ alarm also catches throttled
  invocations that never ran, which `Errors` does not count. About USD 0.20
  a month per module, paid by whoever deploys it. Both publish to the
  module's own topic, so a broken topic silences both (documented).
- **B9 extended to `iam:UpdateAssumeRolePolicy`**: the Service
  Authorization Reference lists `iam:PermissionsBoundary` for it, which
  closes the "rewrite the trust policy" step too.
- **Owner decision, 2026-12-01: live checks deferred** (check 14), as for
  v0.4.0.
- **B13 (SCP quota for `ai-ml-guardrails`) is documented, not enforced**:
  that module cannot see what else is attached to a target.
- **B14 relaxed after review (B17)**: exact names without wildcards
  (`role/ci`) stay valid; only patterns must start with 3 literal characters.

### Checks

Final verification ran on `47229af` from a fresh `git clone` and a fresh
venv installed with `pip install --require-hashes -r requirements-dev.txt`,
on Windows 11, Python 3.12.10, Terraform 1.16.6.

| # | Check | Expected | Status | Evidence / blocker |
|---|---|---|---|---|
| 1 | `pip install --require-hashes -r requirements-dev.txt` on Windows and Linux | installs | PASS (Windows) / CI (Linux) | fresh venv on `47229af`. Before B1 it failed on Windows: `colorama>=0.4 ... must have their versions pinned` |
| 2 | `terraform fmt -check -recursive` | no diff | PASS | `47229af` |
| 3 | `terraform validate` on every module, example and the render fixture | 14 of 14 | PASS | `47229af` |
| 4 | `terraform test` on every module with a suite | all pass | PASS (1.16.6); 1.9.8 in CI | `47229af`: 121 of 121 across 11 modules (baseline 99). 1.9.8 is not installed locally; CI runs it |
| 5 | `ruff check .`, `ruff format --check .` | clean | PASS | `47229af`, ruff 0.17.6 |
| 6 | `pytest -q` | all pass | PASS | `47229af`: 507 passed (baseline 469) |
| 7 | Standalone policy JSON parses and matches the module render | every file | PASS | `json.tool`; `standalone_json_matches_module` tftest |
| 8 | Dependabot PRs #56 and #62 reviewed | pinned and consistent | PASS | merged into the branch at `235a3e5` |
| 9 | Independent reviews: (a) policies and Terraform, (b) Lambdas, tooling and CI, (c) the integrated fix diff | no open in-scope finding | PASS | (a)+(b) on `235a3e5`: B2-B15. (c) on `7f24ae2`: B16-B18, fixed in `f5a9708` and `47229af`. Each fix has a regression test shown failing before the fix |
| 10 | IAM Access Analyzer `ValidatePolicy`, default and all-options renders and the 7 standalone AI/ML SCPs, `aws` | 0 blocking | PASS | 2026-12-01 on `47229af` (fresh clone), us-east-1, read-only SSO role in the commercial dev account (`<dev-account>`). 0 findings on every policy except `data-and-compute` [all options]: WARNING `aws:VpceOrgID` (R9) and 2 `REDUNDANT_RESOURCE` suggestions, unchanged from v0.4.0. Standalone files: 0 findings each (run on `7f24ae2`; unchanged since) |
| 11 | Same, `aws-us-gov` | 0 blocking | PASS (after release) | 2026-12-07, after the release, on `fix/govcloud-live` (policy renders unchanged from v0.5.0 except comments), us-gov-west-1, GovCloud management account. Same result as row 10: 0 findings except `data-and-compute` [all options] (R9 warning, 2 suggestions). Standalone files: 0 findings each. See docs/PROOF.md run 4 |
| 12 | CI green on the release PR (fmt/validate/TFLint, terraform test 1.9.8 and 1.16.4, pytest, Checkov, Trivy, Gitleaks, zizmor, CodeQL) | all green on the head commit | PASS | `0b4fc99` (B19 fix): all 11 checks green, including `terraform test` on 1.9.8 and 1.16.4, TFLint, pytest, Checkov, Trivy, Gitleaks, zizmor and CodeQL. On `15c2553` every check was green except 1.9.8 (B19). The commit after `0b4fc99` changes only this file |
| 13 | README, CHANGELOG and module READMEs match the release | current | PASS | README counts, boundary and SCP tables, size note, latest results; CHANGELOG `[Unreleased]` upgrade notes; module READMEs for every changed module |
| 14 | Live checks: new SCP/boundary statements probed in a sandbox OU, and the new alarms delivering to the encrypted topic | as documented | DEFERRED (owner decision 2026-12-01) | not required for v0.5.0. Offline behavior tests and Access Analyzer cover the policy logic; alarm delivery is only checked with mocked providers. `docs/PROOF.md` keeps listing these statements as not live-probed |
| 15 | Rename `[Unreleased]` to `[0.5.0]`, README `ref` to `v0.5.0`, merge, tag, GitHub release | released | PASS | owner approved the release 2026-12-01 (GovCloud check 11 left open). PR 63 squash-merged as `5442bf0`; CI, Security Scan and CodeQL green on it; tag `v0.5.0` on `5442bf0`, [GitHub release](https://github.com/DustyStudy/aws-org-guardrails/releases/tag/v0.5.0) published 2026-12-02 01:39 UTC |

### Findings

| ID | Severity | Finding | Decision | Status |
|---|---|---|---|---|
| B1 | Low | `requirements-dev.txt` lacks `colorama` (pytest's Windows-only dependency), so `pip install -r requirements-dev.txt` fails on Windows in hash mode; Dependabot's regeneration drops it | Recompile with the documented `uv --universal` command; `tests/test_requirements.py` catches the next drop | FIXED `ef1ffc9` |
| B2 | Medium | `bedrock-logging-enforcement`: a failed re-enable returned `{"statusCode": 500}`, which Lambda counts as success, and a failed SNS publish was only logged, so logging could stay off with no signal | Raise on failure; `_notify` re-raises | FIXED `d5b2496` |
| B3 | Low | SageMaker remediation Lambda: same SNS swallow ("recreate this notebook", "failed to remediate") | `_notify` re-raises | FIXED `d5b2496` |
| B4 | Medium | The four Lambda modules sent failed runs to a DLQ nothing watched; incomplete fix of v0.4.0 F11 | DLQ-depth alarm to the module topic, topic policy and KMS statement for CloudWatch, `dead_letter_queue_arn` output | FIXED `6738711` |
| B5 | Low | Event-driven SageMaker rule matched failed `Create/UpdateNotebookInstance` calls | Match only events without `errorCode` | FIXED `6738711` |
| B6 | Low | Auditor missed a wildcard resource type (`kms:*` on `...:*/*`) | Type segment may be `*` | FIXED `d5b2496` |
| B7 | Low | `iam_eval` evaluated `Action`+`NotAction` (or `Resource`+`NotResource`) on one element; IAM rejects such a statement | Raise | FIXED `d5b2496` |
| B8 | Low | `validate_policies.py --partition aws-us-gov` without a GovCloud region validated against a commercial endpoint | Require a matching region; FIPS endpoint in GovCloud | FIXED `d5b2496`, `f5a9708` |
| B9 | Medium | Boundary: a bounded principal could grant AdministratorAccess to an unbounded role under the delegated path, add itself to its trust policy and assume it (not R1) | Deny Attach/Detach/Put/Delete role and user policies and `UpdateAssumeRolePolicy` unless the target carries this boundary; document that only bounded principals belong under the delegated path | FIXED `7f24ae2` |
| B10 | Low | Boundary left IAM account settings open (password policy, STS preferences, account alias) | Deny | FIXED `7f24ae2` |
| B11 | Low | `ProtectThreatDetection` missed `securityhub:DisableImportFindingsForProduct`, `guardduty:DeleteThreatIntelSet`, `UpdateThreatIntelSet`, `UpdateMemberDetectors` | Add | FIXED `7f24ae2` |
| B12 | Low | No plan-time SCP size check; a GovCloud all-options render with three exempt roles is 5,232 characters, contradicting the README | `max_scp_characters` precondition in `scp-baseline`; README corrected | FIXED `7f24ae2` |
| B13 | Low | `ai-ml-guardrails` per-target SCP count (7 + 4 + FullAWSAccess > 10) | Documented | FIXED `7f24ae2` |
| B14 | Low | `ai-ml-guardrails` exemptions accepted `role/*-*` (incomplete F6) | Patterns need 3 literal characters | FIXED `7f24ae2` |
| B15 | Low | Region validation checked only GovCloud | Validate `aws-cn` too | FIXED `7f24ae2` |
| B16 | Medium | Integrated review: when an alert fails after a successful fix, the retry succeeds and nothing reaches the DLQ, so B2/B3's raise was still silent | Lambda `Errors` alarm per module | FIXED `47229af` |
| B17 | Low | Integrated review: B14 also rejected exact short names (`role/ci`) | Accept exact names | FIXED `f5a9708` |
| B19 | Low | CI on the release commit `15c2553`: the B4 tftest `failure_alarms_can_deliver_to_encrypted_topic` failed on Terraform 1.9.8 in all four Lambda modules. 1.9 does not short-circuit `&&`, so `contains(s.Action, ...)` also ran on the key's root statement, whose `Action` is the string `"kms:*"`. Test-only; module code unaffected, and 1.16 passed | `contains(flatten([s.Action]), ...)` accepts a string or a list. Proven by the 1.9.8 CI job on `0b4fc99` (1.9.8 is not installed locally) | FIXED `0b4fc99` |
| B18 | Low | Integrated review: B15 broke `aws-cn` renders in `guardrails_tools.render` (commercial default regions), and the script had no `aws-cn` region check | Pick `cn-*` regions; check them | FIXED `f5a9708` |

### Residual risks carried forward

R1-R9 and S1-S2 from v0.4.0 (below), unchanged and accepted by the owner
on 2026-11-30. New for v0.5.0:

| ID | Severity | Residual | Why not fixed here |
|---|---|---|---|
| R10 | Low | If a module's SNS topic or its KMS key is broken, neither failure alarm can deliver (both publish to that topic) | A second channel is the deployer's choice; documented in each module README |
| R11 | Low | The `Errors` alarm fires on every failed attempt, including ones a retry later fixes (noisy, not unsafe) | Intended: a lost alert is worse than a duplicate |
| R12 | Low | The new topic policy replaces the default one: same-account principals without an IAM grant lose publish/subscribe on these topics | `bedrock-cost-guardrails` already works this way; in the upgrade notes |

### AWS resources created for this run

None. The only AWS calls were `sts:GetCallerIdentity` and Access Analyzer
`ValidatePolicy`, both read-only, from the owner's read-only SSO role.
Nothing to clean up.

### Next step

1. Merge, tag `v0.5.0` and publish (check 15; approved 2026-12-01).
2. After the release: GovCloud Access Analyzer run (check 11) when GovCloud
   credentials are available.

## v0.4.0 (released 2026-11-29)

Release candidate branch: `claude/project-thread-jarxef` (draft PR against
`main`). Baseline: `main` at `911e7b4`, 35 commits after `v0.3.0`.

Status values: **PASS** (evidence recorded), **FAIL**, **OPEN** (not run
yet), **BLOCKED** (needs access, approval or an external change; the
blocker says what), **DEFERRED** (the owner chose not to require it for
this release).

The release criteria come from the README, `docs/PROOF.md`,
`docs/PROOF-AI-ML.md`, `SECURITY.md`, CI (`.github/workflows/`) and the
supported Terraform range in each module's `versions.tf`. There was no
separate release plan.

### Supported environments

- Terraform `>= 1.9` for `policies`, `scp-baseline`, `permission-boundary`,
  `identity-center` and the examples; `>= 1.5.0` for the AI/ML modules.
  CI tests 1.9.8 (oldest tested) and 1.16.4 (current).
- Partitions `aws` (live-tested) and `aws-us-gov` (rendered and validated,
  not deployed).
- Python 3.12 for the tooling and tests (CI); Lambdas run on the runtime
  each module sets.

### Checks

| # | Check | Expected | Status | Evidence / blocker |
|---|---|---|---|---|
| 1 | `terraform fmt -check -recursive` | no diff | PASS | release branch, Terraform 1.16.4 |
| 2 | `terraform validate` on every module, example and the render fixture | 14 of 14 valid | PASS | release branch, 1.16.4 |
| 3 | Modules declaring `>= 1.5.0` validate on the oldest 1.5 release | 7 of 7 valid | PASS | release branch, Terraform 1.5.7 (SHA-256 checked) |
| 4 | `terraform test` on 1.9.8 and 1.16.4 | all runs pass | PASS | release branch: 99 of 99 on each (baseline 76; new suites for the six workload modules) |
| 5 | `ruff check .` and `ruff format --check .` | clean | PASS | release branch, ruff 0.17.4 |
| 6 | `pytest -q` (policy behavior, evaluator semantics, rollout exception, Lambdas, validation script) | all pass | PASS | release branch: 469 passed (baseline 394) |
| 7 | Standalone policy JSON parses and matches the module render | every file | PASS | `python -m json.tool`; `standalone_json_matches_module` tftest |
| 8 | Every SCP bundle fits 5,120 characters with every option on, and 4 bundles leave a slot for FullAWSAccess | sizes asserted | PASS | `tests/test_scps.py` size tests; largest all-options bundle `data-and-compute`: 4,798 characters (aws) and 5,043 (aws-us-gov); GovCloud with every option on is within 77 characters of the limit |
| 9 | CI on the release PR: fmt/validate/TFLint (now with the AWS ruleset on every module), terraform test matrix, pytest, Checkov, Trivy, Gitleaks, zizmor, CodeQL | all green on the release commit | PASS | all 11 checks green on `1739f51`, `bd8952f` and `b285c23` (TFLint loaded tflint-ruleset-aws 0.49.0); the final head's run is linked from the PR. TFLint and the IaC scans are not run locally by policy |
| 10 | Pre-release security and correctness review, plus an independent review of the integrated diff | no open in-scope finding | PASS | two reviews done (F1-F17 fixed with regression tests, each shown failing before the fix); integrated-diff review found no regressions; its follow-ups F18-F22 are fixed with tests |
| 11 | IAM Access Analyzer `ValidatePolicy` on every rendered policy (default and all-options renders), both partitions (`scripts/validate_policies.py`), plus the 7 standalone AI/ML SCPs | 0 blocking findings | PASS (commercial); GovCloud not run | Run 2026-11-30 on `bd8952f` from the owner's computer, partition `aws`, us-east-1, read-only profile. 0 ERROR/SECURITY_WARNING findings; 0 findings on every policy except `data-and-compute` [all options]: WARNING `TYPE_MISMATCH` on `ec2:Attribute/HttpPutResponseHopLimit` (fixed as F23; a rerun on `b285c23` with the same profile shows it gone, 0 blocking, exit 0), WARNING `USE_CONDITION_KEY_ONLY_WITH_SUPPORTED_SERVICES` on `aws:VpceOrgID` (R9), and 2 `REDUNDANT_RESOURCE` suggestions (harmless). 7 standalone files: 0 findings each. GovCloud: no GovCloud credentials on that computer |
| 12 | Live probes of SCP statements added since v0.3.0, in a sandbox OU | probes match expectations | DEFERRED (owner decision 2026-11-30) | needs a sandbox organization, credentials and approval to attach SCPs (`proof/` has the harness). Not live-probed yet: `DenySessionManagerPreferencesChanges`, `DenyBackupDestruction`, `DenyEmrLogBucketOutsideOrg`, `DenyAthenaResultsBucketOutsideOrg`, `DenyTaggedKmsKeysOffOrgNetwork`, `DenyVendorOffNetwork*`, `RequireImdsHopLimitOne`, `DenyServiceSpecificCredentials`, `iam:PassRole` in `DenyProtectedRoleChanges`, the new audit-logging and threat-detection actions, the boundary's identity-provider and boundary-swap denies, and the `FederatedUser` match from this review. Run 3 covered instance protection |
| 13 | README, module READMEs, `docs/PROOF-AI-ML.md` and CHANGELOG match the release | numbers and claims current | PASS | README counts, Access Analyzer scope, boundary `sts:AssumeRole` limit, install command and a latest-results section; CHANGELOG upgrade notes |
| 14 | CHANGELOG `[Unreleased]` becomes `[0.4.0] - <date>`, README usage `ref` becomes `v0.4.0`, compare link added | done in the commit that is tagged | PASS | owner approved the release 2026-11-30; dated 2026-11-29 (owner's local date, as earlier releases are) |
| 15 | Tag `v0.4.0` and GitHub release published after merge | released | PASS | tag `v0.4.0` on merge commit `b545ca9`; GitHub release published 2026-11-30 |

### Findings from the pre-release review

Review 1 covered the Terraform modules, examples and policy JSON; review 2
covered the Lambdas, evaluator, scripts, CI and the gateway Dockerfile.
F = fix in this release, R = residual risk for the owner, S = suspected,
needs a live check.

| ID | Severity | Finding | Decision | Status |
|---|---|---|---|---|
| F1 | Medium | `scp-baseline` plans zero SCPs without error when `enabled_bundles` is empty, names only unknown bundles, or names only `region-restriction` while it is off (the precondition sits on a `for_each` resource with no instances) | Fix, with `expect_failures` tests | FIXED |
| F2 | Medium | `ai-ml-guardrails` accepts `target_ids = []`: policies are created and nothing is attached | Fix, copy `scp-baseline` validation | FIXED |
| F3 | Medium | Model allow-list denies only `InvokeModel` and `InvokeModelWithResponseStream`; the bidirectional stream is not covered | Fix with `bedrock:InvokeModel*`. `CreateModelInvocationJob` stays a documented gap: its request resources cannot be checked offline, and a wrong `NotResource` deny would block approved batch jobs | FIXED |
| F4 | Medium | `DenyBedrockToIamUsers` and `DenySesToIamUsers` match `aws:PrincipalType = User` only; a leaked user key can call `sts:GetFederationToken` and use the `FederatedUser` session | Fix: match `User` and `FederatedUser` | FIXED |
| F5 | Medium | Five workload modules declare `hashicorp/aws >= 5.0` but use `data.aws_region.current.region`, which exists only in provider 6.x; AI/ML-side modules have no `< 7.0` cap | Fix constraints to `>= 6.0, < 7.0` | FIXED |
| F6 | Low | Inputs that silently weaken policies: `delegated_role_path = "/*/"`; all-wildcard exempt ARNs in `ai-ml-guardrails` | Fix with validation | FIXED |
| F7 | Low | Six KMS keys lack an explicit `deletion_window_in_days`; two bucket policies lack a TLS-only deny; four Lambda roles may write to any log group in the account | Fix | FIXED |
| F8 | Low | `examples/commercial` hard-codes `arn:aws:` | Fix with the partition | FIXED |
| F9 | Low | `bedrock_logging_admin_role_arns` recommends a role name outside the protected `security-*` prefix, so an account admin could re-trust it | Document the protected-prefix naming; default role names unchanged (renaming would replace deployed roles) | FIXED |
| F10 | Medium | `ai-agent-iam-auditor`: a non-`ClientError` (for example `EndpointConnectionError` where `bedrock-agent` has no endpoint) in the agent discovery path aborts the run before the alert, discarding every finding | Fix: record it as a coverage gap | FIXED |
| F11 | Medium | `ai-agent-iam-auditor`: a failed SNS publish (for example a report over 256 KB) is logged and the run returns success | Fix: fail the invocation; truncate oversized reports | FIXED |
| F12 | Medium | CI runs `tflint --recursive` without `--config`, so the root `.tflint.hcl` (AWS ruleset) does not apply to modules | Fix: pass the root config | FIXED |
| F13 | Medium | `scripts/validate_policies.py` sends only the default render to Access Analyzer; no opt-in statement is ever validated | Fix: validate an all-options render too | FIXED |
| F14 | Low | Auditor's service-wildcard rule fires only on a literal `Resource: "*"` (misses `NotResource`, `arn:aws:s3:::*`, `key/*`); env lists are case-sensitive | Fix | FIXED |
| F15 | Low | Tests that cannot fail: SageMaker pending-tag gate; auditor managed-policy evaluation | Fix the tests | FIXED |
| F16 | Low | Evaluator matches ARN operators as one glob across colons; AWS matches each ARN component | Fix component-wise | FIXED |
| F17 | Low | `requirements-validate.txt` is not hash-pinned but is installed next to live AWS credentials | Fix: hash-lock it | FIXED |
| R5 | Low | `bedrock-logging-enforcement` does not compare the video and audio delivery flags | Residual: writing those fields cannot be checked offline per Region | ACCEPTED for v0.4.0 (owner, 2026-11-30) |
| R6 | Low | SageMaker Lambda: returns `remediated: true` for compliant notebooks; `AUTO_RESTART` can start a notebook that was stopped before; a duplicate `Stopped` event sends a false failure alert | Residual, noisy rather than unsafe | ACCEPTED for v0.4.0 (owner, 2026-11-30) |
| R7 | Low | Gateway Dockerfile base image has no digest and Dependabot has no `docker` ecosystem; the `claude` binary is not checksum-verified | Residual, reference deployment | ACCEPTED for v0.4.0 (owner, 2026-11-30) |
| F18 | Low | `ses_iam_user_exempt_principal_arns` accepts an all-wildcard user name (same class as F6); a wildcard-only `protected_role_name_prefixes` entry lets `role/*` exemptions through | Fix both | FIXED |
| F19 | Low | `ai-ml-guardrails` provider constraint uncapped; `examples/govcloud` hard-codes the partition | Fix | FIXED |
| F20 | Low | Evaluator raises on a malformed ARN pattern only when it is compared | Fix: validate every value first | FIXED |
| F21 | Low | Auditor wildcard rule misses `s3:*` on `arn:aws:s3:::*/*` and `sts:*` on IAM role ARNs (not regressions) | Fix | FIXED |
| F22 | Low | The validation script's all-options drift test compares against the test fixture, not the module's variables | Fix | FIXED |
| R8 | Low | Auditor: if the findings publish succeeds and the INCOMPLETE publish fails, the Lambda retry re-sends the findings | Residual, duplicate mail rather than a lost alert | ACCEPTED for v0.4.0 (owner, 2026-11-30) |
| F23 | Medium | `RequireImdsHopLimitOneOnModify` uses `NumericNotEquals` on the String-typed key `ec2:Attribute/HttpPutResponseHopLimit` (Access Analyzer `TYPE_MISMATCH`), so the opt-in deny may never match | Fix: `StringNotEquals`, with a test that rejects Numeric operators on `ec2:Attribute/*` keys | FIXED |
| R9 | Low | Access Analyzer warns that `aws:VpceOrgID` works only with some services (`DenyTaggedKmsKeysOffOrgNetwork`). The statement is KMS-only and uses `StringNotEqualsIfExists`, so if KMS did not populate the key, calls through an org VPC endpoint would be denied too (over-deny, never a bypass) | Residual: confirm KMS support or probe live before enabling the opt-in | ACCEPTED for v0.4.0 (owner, 2026-11-30) |
| R1 | Medium | Permissions boundary does not restrict `sts:AssumeRole`: a bounded principal can assume a same-account unbounded role that trusts the account root (CDK bootstrap roles do) | **Residual risk for owner review.** Closing it changes what bounded teams can do (product decision). Documented as a limit in the README | ACCEPTED for v0.4.0 (owner, 2026-11-30) |
| R2 | Low | `claude-apps-gateway`: RDS uses the default `aws/rds` key (fixing forces DB replacement); RDS log exports go to auto-created log groups with no retention or KMS; ALB to task is HTTP | Residual, reference deployment | ACCEPTED for v0.4.0 (owner, 2026-11-30) |
| R3 | Low | Trust policies for `ssm`, `ecs-tasks` and `monitoring.rds` have no `aws:SourceAccount`/`aws:SourceArn`; `bedrock-cost-guardrails` KMS grant to `budgets`/`costalerts` has no condition | Residual: adding conditions that are wrong would break the modules at run time and cannot be checked offline | ACCEPTED for v0.4.0 (owner, 2026-11-30) |
| R4 | Low | `identity-center` accepts any managed policy, including AdministratorAccess, as the boundary; vendor CIDRs `0.0.0.0/1` + `128.0.0.0/1` pass the `/0` check | Residual, input hygiene | ACCEPTED for v0.4.0 (owner, 2026-11-30) |
| S1 | Unverified | Budget filter `Service = "Amazon Bedrock"` may miss third-party model spend billed as Marketplace services; Budgets in GovCloud | Needs a live billing check | ACCEPTED for v0.4.0 (owner, 2026-11-30) |
| S2 | Unverified | SageMaker KMS requirement covers `CreateTrainingJob` only; `UpdateGuardrail` can empty a guardrail; region carve-outs may lack some global services; `bedrock-logging-enforcement` is one Region per account | Needs live checks or product decisions | ACCEPTED for v0.4.0 (owner, 2026-11-30) |

### Decisions

- **Version 0.4.0.** The changes since v0.3.0 add opt-in statements and
  widen some default-on statements (for example `iam:PassRole` on protected
  roles), which can break automation that relied on the gap. The project is
  pre-1.0, so a minor bump signals that; the CHANGELOG carries the "check
  before upgrading" notes.
- **Dependabot PR #56** (boto3 1.44.0 to 1.44.5, ruff 0.17.4 to 0.17.5,
  dev and validation tooling only) stays a separate PR; it does not change
  shipped code.
- **Owner decision, 2026-11-30: follow the release lead's
  recommendations.**
  - Residual risks R1-R8 and suspected items S1-S2 ship as documented
    limits in v0.4.0 and are not fixed here. R1 (the boundary does not
    limit `sts:AssumeRole`) is in the README's limits section.
  - Live sandbox probes (check 12) are deferred. Every statement they would
    cover is opt-in and off by default, except the widened `PassRole` and
    the new audit-logging and threat-detection actions, which the offline
    behavior tests cover. `docs/PROOF.md` keeps listing them as not
    live-probed.
  - Access Analyzer (check 11) runs before the merge, read-only, from the
    owner's computer.
  - The merge and the `v0.4.0` tag wait for that result and an explicit go.

### AWS resources created for this run

None. No AWS API call succeeded from this environment.

### Next step

Everything that can be done without the owner is done. To release:

1. Owner reviews residual risks R1-R8 and suspected items S1-S2, and
   decides whether any must be fixed before v0.4.0.
2. Provide a read-only role with `access-analyzer:ValidatePolicy` (both
   partitions) and run `python scripts/validate_policies.py` (check 11).
3. Decide whether the newer statements need a live sandbox run before
   release (check 12). It needs a sandbox organization and approval to
   attach SCPs; `proof/` has the harness.
4. Approve the merge; then rename `[Unreleased]`, bump the README `ref`,
   tag `v0.4.0` and publish the release (checks 14 and 15).
