# GovCloud live proof

Probes the guardrails with real API calls in an `aws-us-gov` organization.
The stack uses the organization's own exempt principals (a deploy role and the
Identity Center `AccountAdmin` role) and protected prefixes. It attaches every
SCP under test to one member account, so the result does not depend on what the
organization attaches higher up. An account can have 10 SCPs, so it runs in two
phases, set by the `phase` variable:

| What | Where | Why |
|---|---|---|
| Permissions boundary, `app-deployer` (admin + boundary), `guardrails-probe-workload` (admin, not exempt), one role under a protected prefix | member account | the principals the probes act as and on |
| `baseline` phase: all four `scp-baseline` bundles, allowing only `us-gov-west-1` | member account | what `proof/probe.py` tests; `us-gov-east-1` is the denied region |
| `ai-ml` phase: all seven AI/ML SCPs, and the `core` and `data-and-compute` bundles | member account | what `proof/run2/probe.py` tests |
| One Identity Center permission set with the boundary, assigned to one user | management account | the `identity-center` module |

Nothing here is billed. The probes launch one `t3.nano` for a few minutes and
make two tiny Bedrock calls.

## Principals

In this organization the Identity Center `AccountAdmin` session is exempt, so
it plays break-glass. The non-exempt principal is an assumed role. Both
probe scripts take that into account (`--workload-role`, and the
`workload_role_arn` output).

## Run

Run from the repository root. Print the target first: partition `aws-us-gov`,
management account and member account, region `us-gov-west-1`.

```powershell
cd proof/govcloud
terraform init
# terraform.tfvars: see variables in main.tf
terraform plan -var phase=baseline -out=<scratch>/gc-proof.tfplan
terraform apply <scratch>/gc-proof.tfplan
cd ../..

$env:AWS_USE_FIPS_ENDPOINT = "true"   # assumed-role sessions do not inherit the profile's FIPS setting

# Baseline SCPs + boundary
python proof/probe.py --profile <member-account-admin-profile> `
  --workload-role <workload_role_arn> --app-deployer-role <app_deployer_role_arn> `
  --boundary-policy <boundary_policy_arn> `
  --region us-gov-west-1 --second-region "" --denied-region us-gov-east-1 `
  --protected-prefix govcloud-org- --protected-role <protected_role_name> --launch-instance

# Swap the SCPs: plan and apply again with phase=ai-ml, then write the outputs
terraform -chdir=proof/govcloud output -json > <scratch>/gc-outputs.json

# AI/ML SCPs + Identity Center (needs a current `aws sso login` for the assigned user)
python proof/run2/probe.py --profile <member-account-admin-profile> `
  --management-profile <management-profile> --outputs <scratch>/gc-outputs.json --region us-gov-west-1
```

Teardown: `terraform plan -destroy -out=<scratch>/gc-proof-destroy.tfplan`,
then apply that plan, then `terraform state list` must print nothing.

## GovCloud differences the probes handle

- `account:EnableRegion` is skipped: the Account Management API has no
  GovCloud endpoint.
- Bedrock model IDs: GovCloud has no inference profile for an Amazon model,
  so the profile probes use `us-gov.nvidia.nemotron-nano-9b-v2` (allowed) and
  `us-gov.openai.gpt-oss-20b-1:0` (not allowed).
- If Bedrock model access is not enabled in the account, an allowed model
  call fails with "You don't have access to the model". That request passed
  every policy, so it is reported as not denied, with the reason.

Results: [docs/PROOF.md](../../docs/PROOF.md#run-4-2026-12-07-govcloud).
