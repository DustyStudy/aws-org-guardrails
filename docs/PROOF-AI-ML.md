# What is verified, and what is not

The `ai-ml-guardrails` SCPs were attached in real AWS organizations and
probed with real Bedrock and SageMaker calls: in commercial AWS on
2026-10-06 ([run 2](PROOF.md#run-2-2026-10-06-aiml-scps-newer-statements-and-identity-center)),
and in GovCloud on 2026-12-07, where all seven were attached and five
were exercised, every probe matching
([run 4](PROOF.md#run-4-2026-12-07-govcloud)). `ai-agent-iam-auditor`,
`bedrock-logging-enforcement` and `sagemaker-notebook-exposure` were deployed
and probed in GovCloud on 2026-12-23
([run 5](PROOF.md#run-5-2026-12-23-bedrock-api-keys-and-the-lambda-modules-in-govcloud)).
`bedrock-cost-guardrails` and `claude-apps-gateway` have not been deployed in
either partition; their evidence is offline: plan-time
tests (each now includes an `aws-us-gov` run), Lambda unit tests, static
analysis, and IAM Access Analyzer policy validation. This page lists what
each covers and the gaps.

Numbers are from a local run on 2026-12-07 (Terraform 1.16.6) unless a row
says otherwise. CI runs everything except Access Analyzer on every pull
request.

## Summary

| Check | Result |
|---|---|
| `terraform test`, AI/ML modules | `ai-ml-guardrails` 28, `bedrock-logging-enforcement` 12, `ai-agent-iam-auditor` 6, `sagemaker-notebook-exposure` 6 + 7, `bedrock-cost-guardrails` 3, `claude-apps-gateway` 5: all passed |
| pytest, the three Lambdas | 77 passed (auditor 46, logging enforcement 16, notebook exposure 15) |
| pytest, AI/ML SCPs evaluated with `aws-us-gov` ARNs (`tests/test_ai_ml_govcloud.py`) | 16 passed |
| IAM Access Analyzer `ValidatePolicy` (`SERVICE_CONTROL_POLICY`), the seven standalone SCPs | 0 findings each in `aws` and in `aws-us-gov` (GovCloud: 2026-12-07). Not re-run since `restrict-bedrock-foundation-models.json` gained its `bedrock-mantle` statement |
| Checkov (`--framework terraform`, 118 resources) | 331 passed, 0 failed, 23 skipped (2026-09-29; CI runs it on every PR) |
| Trivy config scan, Gitleaks, `terraform fmt`, TFLint | Run in CI on every PR |

Every Checkov skip is an inline `checkov:skip=<ID>: <reason>` comment next to
the resource.

## What the `terraform test` runs assert

The AWS provider is mocked. Each run decodes the SCP JSON that Terraform
renders and checks the statements.

| Run | What it asserts |
|---|---|
| `defaults_create_three_policies` | The defaults create the logging, notebook and encryption SCPs, leave the model allow-list off, and name each policy with `name_prefix` |
| `every_policy_attaches_to_every_target` | Every enabled policy attaches to every target, and to nothing else |
| `logging_and_guardrail_deletion_are_denied` | Deleting Bedrock invocation logging and Bedrock Guardrails is denied |
| `notebooks_need_vpc_no_internet_no_root` | Notebooks with direct internet access, root access, or no VPC subnets are denied |
| `sagemaker_requires_kms_keys` | Notebooks and training jobs without a volume or output KMS key are denied |
| `model_allow_list_keeps_inference_profiles` | With the allow-list on, only the allowed models and inference profiles are exempt from the deny |
| `mantle_allow_list_is_opt_in` | Without `allowed_bedrock_mantle_model_patterns`, the policy does not mention `bedrock-mantle` |
| `mantle_allow_list_denies_other_models`, `mantle_empty_allow_list_denies_every_model` | With a list, the three `bedrock-mantle` actions that take a model are denied for any other model; with an empty list, for every model |
| `bedrock_denied_to_iam_users_only` | The Bedrock deny keys only on `aws:PrincipalType` `User` and `FederatedUser` (roles and Identity Center sessions are untouched) and covers invocation, Bedrock API keys, model discovery and model enablement |
| `bedrock_iam_user_exemptions_render` | Exempt IAM users are carved out with `ArnNotLike` on `aws:PrincipalArn` |
| `bedrock_exemption_must_be_an_iam_user` | An exemption that isn't an IAM user ARN is rejected at plan time |
| `disabled_policies_are_not_created` | Turning every policy off creates no policies and no attachments |
| `standalone_json_matches_module` | Each file in `policies/ai-ml-guardrails/` matches the policy the module renders, so the standalone JSON cannot drift |

## What the pytest suites cover

The boto3 clients are replaced with mocks. The suites check what each
Lambda must and must not touch:

- `bedrock-logging-enforcement` (16 tests, including one that checks the
  Bedrock client resolves to the FIPS endpoint in GovCloud): a compliant configuration is
  left alone; a missing one is re-enabled and notified; logging to another
  bucket counts as drift; with no destination configured, the function
  refuses to act.
- `ai-agent-iam-auditor` (46 tests): an AI-service role with admin rights is
  flagged, a scoped one is not; a role found through both a trust policy
  and a Bedrock Agent action group is reported once; a Bedrock AgentCore
  role that can reach every runtime, memory or secret is flagged, one
  scoped to its own agent is not.
- `sagemaker-notebook-exposure` (15 tests): an exposed running notebook is
  tagged and stopped; a notebook whose update fails keeps its
  pending-remediation tag.

## Reproduce it

```bash
# Plan-time SCP tests (no AWS credentials needed)
terraform -chdir=modules/ai-ml-guardrails init -backend=false
terraform -chdir=modules/ai-ml-guardrails test

# Lambda tests
pip install pytest boto3
python -m pytest tests -q

# Static analysis
checkov -d terraform --framework terraform

# Access Analyzer (needs credentials with access-analyzer:ValidatePolicy)
for f in policies/ai-ml-guardrails/*.json; do
  aws accessanalyzer validate-policy \
    --policy-type SERVICE_CONTROL_POLICY \
    --policy-document "file://$f" \
    --query 'findings[].[findingType,issueCode]' --output text
done
```

## Gaps

- **The Lambda modules ran in GovCloud only,** and `bedrock-cost-guardrails`
  has not been deployed. The auditor's scan of Bedrock agent action groups
  has no live proof: AWS no longer lets new accounts create a Bedrock agent.
  What else the runs left out is listed in
  [PROOF.md](PROOF.md#not-covered-by-these-runs).
- **`bedrock-cost-guardrails` cannot run in GovCloud.** AWS Budgets and Cost
  Explorer have no GovCloud endpoint, so the module stops at plan time in
  `aws-us-gov`. Deploy it in the paired commercial account. Whether
  GovCloud Bedrock spend shows up there under the same service name is
  unverified.
- **No Bedrock model call completed in GovCloud.** Model access was not
  enabled in the test account, so allowed calls reached Bedrock and stopped
  at the missing model grant, after every policy had allowed them.
- **`claude-apps-gateway` is a reference deployment** of a third-party
  container and was not deployed in GovCloud: the test organization's cost
  guard denies its load balancer, NAT gateway and VPC endpoints. Its README
  lists what is unverified there. Nothing here tests the gateway itself.
