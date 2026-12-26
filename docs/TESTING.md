# Testing

The tests run against the exact JSON Terraform will deploy, so a broken
condition key or a hard-coded partition fails CI before anything is
attached. [DESIGN.md](DESIGN.md#how-the-tests-were-checked) lists the
deliberate bugs used to check the suite itself, and [PROOF.md](PROOF.md) holds
the live runs.

## Run the checks

```sh
# The fast checks CI runs, quiet on success
# (needs terraform and Python 3.12; init downloads providers; no AWS credentials)
pip install --require-hashes -r requirements-dev.txt
bash scripts/check.sh             # both parts below
bash scripts/check.sh terraform   # terraform fmt -check, then init + validate per root
bash scripts/check.sh python      # ruff, pytest (boto3 mocked), policy JSON parses

# Module tests (mocked AWS provider; no credentials)
cd modules/scp-baseline && terraform init -backend=false && terraform test

# Optional: ask IAM Access Analyzer to validate the rendered policies
pip install --require-hashes -r requirements-validate.txt
python scripts/validate_policies.py   # default render and every opt-in statement
```

The behavior tests run on a small evaluator in
[`guardrails_tools/iam_eval.py`](../guardrails_tools/iam_eval.py). It supports
only the IAM features these policies use and raises on anything else, so a
new statement cannot pass a test because the evaluator skipped part of it.
Its own semantics are pinned down in
[`tests/test_iam_eval.py`](../tests/test_iam_eval.py).

The required `Terraform fmt, validate and TFLint` and
`Policy behavior and Lambda tests (pytest)` jobs call `check.sh terraform`
and `check.sh python`. TFLint, `terraform test` on two Terraform versions,
Checkov, Trivy, Gitleaks, zizmor and CodeQL stay CI-only.
`.github/CODEOWNERS` lists the risky paths.

## Latest test results

v0.7.0, verified on 2026-12-23 from a clean worktree of the release branch,
Windows 11, Terraform 1.16.6. The release evidence is in
[RELEASE_CHECKLIST.md](../RELEASE_CHECKLIST.md).

| Check | Result |
|---|---|
| `terraform fmt`, `terraform validate` (14 roots plus the three GovCloud proof stacks) | pass |
| `terraform test` (mocked providers), every module with an `aws-us-gov` case; CI runs 1.9.8 and 1.16.4 | 153 of 153 |
| `ruff check`, `ruff format --check` | pass |
| `pytest` (boto3 mocked) | 632 passed |
| Checkov, Trivy, Gitleaks, zizmor, CodeQL, TFLint (AWS ruleset on every module) | run in CI on the pull request |
| IAM Access Analyzer `ValidatePolicy`, default and all-options renders plus the standalone AI/ML SCPs | 0 blocking findings in `aws` and in `aws-us-gov` (2026-12-23) |
| Live probes in a GovCloud organization: baseline SCPs, region bundle, boundary, five of the seven AI/ML SCPs, Identity Center | 61 of 61 probes and 6 of 6 read-backs matched ([run 4](PROOF.md#run-4-2026-12-07-govcloud)); stack destroyed afterwards |
| Live run in GovCloud on 2026-12-23: Bedrock API keys, the AI/ML and baseline SCPs, Identity Center, the three Lambda modules | 69 of 69 probes, 6 of 6 read-backs and 19 of 19 module checks matched ([run 5](PROOF.md#run-5-2026-12-23-bedrock-api-keys-and-the-lambda-modules-in-govcloud)); stacks destroyed afterwards |
| Added since run 4 with offline tests only | the `bedrock-mantle` model allow-list, and every statement [PROOF.md](PROOF.md#not-covered-by-these-runs) does not name |

Access Analyzer ran read-only and created nothing. The live probes ran
against a proof stack attached to one GovCloud member account.
