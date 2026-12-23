# Live proof of the detective and remediation modules

Deploys `ai-agent-iam-auditor`, `bedrock-logging-enforcement` and both
`sagemaker-notebook-exposure` variants into one member account, creates the
problems they exist to catch, and checks that they react. `probe.py` lists
every check in its docstring.

## Before you apply

- Use a sandbox member account and a profile that is exempt from the
  organization's Config protections.
- `proof/govcloud` and `proof/run2` must not be applied at the same time.
  Their SCPs deny the notebooks and logging changes this probe makes.
- The second region (`config_region`) must have no AWS Config recorder; AWS
  allows one per region.
- Bedrock model invocation logging must be off in the first region. The
  module takes it over within five minutes of the apply.
- The account needs a CloudTrail trail that logs management events in the
  first region; without one the notebook create event never reaches EventBridge.

## Cost

Well under 1 USD for a run of about an hour: three `ml.t3.medium` notebooks
for a few minutes, four KMS keys prorated by the hour, and a handful of Config
items. The modules' KMS keys then wait 30 days for deletion, which is free.

## Run

Print the target first: partition, account and both regions. From the
repository root, with `terraform.tfvars` setting `sandbox_profile` and
`sandbox_account_id`:

```powershell
terraform -chdir=proof/modules init
terraform -chdir=proof/modules plan -out=<scratch>/modules.tfplan
terraform -chdir=proof/modules apply <scratch>/modules.tfplan
terraform -chdir=proof/modules output -json > <scratch>/modules.json

$env:AWS_USE_FIPS_ENDPOINT = "true"
python proof/modules/probe.py --profile <sandbox-admin-profile> --outputs <scratch>/modules.json
```

Tear down with a saved destroy plan. The probe empties the module's two log
buckets first, because they have no `force_destroy`. S3 access logs can still
arrive afterwards; if the destroy reports a bucket that is not empty, run the
probe again with `--cleanup-only` and repeat the destroy.
