# Release checklist: v0.4.0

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

## Supported environments

- Terraform `>= 1.9` for `policies`, `scp-baseline`, `permission-boundary`,
  `identity-center` and the examples; `>= 1.5.0` for the AI/ML modules.
  CI tests 1.9.8 (oldest tested) and 1.16.4 (current).
- Partitions `aws` (live-tested) and `aws-us-gov` (rendered and validated,
  not deployed).
- Python 3.12 for the tooling and tests (CI); Lambdas run on the runtime
  each module sets.

## Checks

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
| 15 | Tag `v0.4.0` and GitHub release published after merge | released | OPEN | owner approved 2026-11-30 (decision card); tagged on the merge commit after CI passes |

## Findings from the pre-release review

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

## Decisions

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

## AWS resources created for this run

None. No AWS API call succeeded from this environment.

## Next step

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
