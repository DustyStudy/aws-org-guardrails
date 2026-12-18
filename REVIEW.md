# Review rules

For Claude Code Review and `/code-review` on this repo. These are public AWS Organizations
guardrails (SCPs, a permissions boundary, AI/ML SCPs and auditing Lambdas) that consumers
attach to whole organizations in both the `aws` and `aws-us-gov` partitions. The worst
failure here is an SCP that locks people out of what they must keep, or that silently stops
denying what it claims to deny.

## Important

Mark a finding **Important** only when it is one of these:

- An SCP or boundary statement that denies what it shouldn't: it can lock out the management
  account's pipeline, the break-glass role or the exempt principals (`exempt_principal_arns`,
  the `security-*` role names), blocks a service-linked role or an AWS service principal the
  docs say keeps working, or denies a region or action the module's inputs allow.
- A statement that fails to deny what it claims: a missing action or `...Arn` condition-key
  variant, a `NotAction`/`NotResource` or condition (`StringNotEquals` vs `StringNotLike`, a
  wrong key type, `IfExists`, a missing `Null` check) that opens a gap, an exemption wider
  than documented, or a README/CHANGELOG claim the rendered policy does not back.
- A hardcoded `arn:aws:` instead of `data.aws_partition.current.partition` (or `arn:*:` where
  the policy is partition-neutral by design), including in provider `assume_role` blocks, or
  Lambda Python that builds an ARN or checks a partition without handling `aws-us-gov`.
- A policy that breaks in GovCloud or outside the allowed regions: a service, action,
  condition key or endpoint GovCloud does not offer, a GovCloud region other than
  `us-gov-west-1` or `us-gov-east-1`, a missing FIPS endpoint, a global service the region
  deny no longer exempts, or a commercial default checked against the GovCloud partition.
- IAM wider than needed: a Lambda or proof role with `Resource = "*"` or a wildcard action a
  specific ARN would cover, a trust policy without `aws:SourceAccount`/`aws:SourceArn` or a
  pinned OIDC subject, or an SCP over the per-target size or count limit.
- A KMS key without `enable_key_rotation = true` or with a `deletion_window_in_days` outside
  7-30 or unset, or an S3 bucket missing its public access block, versioning, server access
  logging or the `aws:SecureTransport = "false"` deny.
- A test change that lets a policy pass without checking it: a weakened assertion, an
  `iam_eval.py` change that skips part of a statement instead of raising, or a removed case.
- A workflow change that weakens hardening: an action not pinned to a full SHA, wider
  `permissions` than the top-level `contents: read`, `persist-credentials` not false, a
  harden-runner step removed, static AWS keys instead of OIDC, untrusted PR input in a
  `run:` line, or an `if:` on or a rename of a required job
  (`Policy behavior and Lambda tests (pytest)`, `Terraform fmt, validate and TFLint`,
  `terraform test (Terraform 1.16.4)`, `terraform test (Terraform 1.9.8)`).

What broke before: `permission-boundary` could not be planned in `aws-us-gov` because the
policies module checked its commercial default `allowed_regions` against the partition
(0.6.0); `RequireImdsHopLimitOneOnModify` used `NumericNotEquals` on a String key, so it
never denied (0.4.0); the boundary let a bounded principal grant AdministratorAccess to an
unbounded role and assume it (0.5.0); `bedrock-logging-enforcement`'s bucket name went over
63 characters (0.6.0); TFLint loaded no ruleset, and two tests could not fail (0.4.0);
`validate_policies.py` could validate a GovCloud render against a commercial endpoint (0.5.0).

## Evidence

Every finding names the file and line. A finding about an AWS action, condition key, service
principal, GovCloud availability or SCP evaluation links the AWS documentation (Service
Authorization Reference or the SCP docs) that shows it, or names the test in `tests/` that
would show it. No evidence, no finding.

## Skip

- Generated files: `requirements-*.txt` hashes and `.terraform.lock.hcl` files.
- Recorded proof output (`proof/rollout/RESULTS.md`, `docs/PROOF.md`, `docs/PROOF-AI-ML.md`).
- Anything `scripts/check.sh` or CI already checks: `terraform fmt` and `validate`,
  `terraform test`, ruff, pytest, policy JSON parsing, TFLint, Checkov, Trivy, Gitleaks,
  zizmor, CodeQL.
- Wording and style preferences in prose that is factually right.

## Nits

Report at most 5 nits per review, and none once the PR has had a review/fix round. Never
block a merge on a nit.
