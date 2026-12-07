# ai-ml-guardrails (Terraform)

Deploys the SCP library in [`policies/ai-ml-guardrails/`](../../policies/ai-ml-guardrails/)
and attaches them to the Organizations targets (OUs, accounts, or the
root) you specify — protects Bedrock's audit trail, optionally restricts
which foundation models can be invoked, and locks down SageMaker notebook
instances (no direct internet access, no root access, VPC + KMS
required). An opt-in SCP denies Bedrock discovery and invocation to IAM
users, so leaked long-term keys can't be used for LLMjacking.

Full policy descriptions and variables live in
[`policies/ai-ml-guardrails/README.md`](../../policies/ai-ml-guardrails/README.md#using-terraform) —
this directory just holds the module (`main.tf`, `variables.tf`,
`outputs.tf`, `versions.tf`).

Quick start:

```hcl
module "ai_ml_guardrails" {
  source = "github.com/DustyStudy/aws-org-guardrails//modules/ai-ml-guardrails"

  target_ids                                = ["ou-abcd-11111111", "123456789012"]
  enable_restrict_bedrock_foundation_models = true
  allowed_bedrock_model_patterns            = ["anthropic.claude*", "amazon.titan*"]
}
```

`enable_deny_bedrock_long_term_credentials` is also off by default. Before
turning it on, check CloudTrail for Bedrock calls whose
`userIdentity.type` is `IAMUser` or `FederatedUser`; any such caller is
denied once it's on, unless listed in
`bedrock_iam_user_exempt_principal_arns`. The deny matches
`aws:PrincipalType` `User` and `FederatedUser`, so a leaked user key can't
get around it with `sts:GetFederationToken`. Roles and Identity Center or
SAML sessions (`AssumedRole`) are not matched. The exemption list holds
IAM user ARNs, so sessions an exempt user mints with `GetFederationToken`
(`arn:<partition>:sts::<account>:federated-user/<name>`) stay denied. An
exact user name with no `*` or `?` (`user/bi`) is accepted; a pattern
whose user name (or path) does not start with at least three non-wildcard
characters (`user/*`, `user/*-*`) is rejected.

`bedrock_logging_admin_role_arns` is empty by default, which leaves
Bedrock invocation logging reconfigurable by anyone with IAM permission.
List the roles that may call `PutModelInvocationLoggingConfiguration`,
including the `bedrock-logging-enforcement` Lambda role, and everyone else
is denied:

```hcl
  bedrock_logging_admin_role_arns = [
    "arn:*:iam::*:role/bedrock-logging-enforcement-bedrock-logging-role",
  ]
```

An exact role name with no `*` or `?` (`role/ci`) is accepted; a pattern
whose role name (or path) does not start with at least three non-wildcard
characters (`role/*`, `role/*-*`) is rejected, because it would exempt
nearly every role. This module does not protect the listed roles
themselves: an account admin who can change an exempt role's trust policy
can assume it and reconfigure logging. Give those roles a name under a
prefix that only your exempt principals may change (the `scp-baseline`
core bundle protects `security-*` by default; set the Lambda module's
`name_prefix` to match) and list that name here.

`enable_deny_sagemaker_default_bucket_outside_org` is off by default.
Before turning it on, check S3 data events for buckets named
`sagemaker-<region>-<account-id>` that belong to an account outside the
organization; access to them is denied once it's on.
The deny also covers `s3:ListBucket`, which `HeadBucket` authorizes as.
A bucket that does not exist yet has no `aws:ResourceOrgID`, so the SDK's
first `default_bucket()` check in a fresh account is denied too. If S3
returns that as 403 rather than 404, the SDK reports the bucket as
"exists, but access is forbidden" and never creates it (not yet checked
live). Create `sagemaker-<region>-<account-id>` in each account, or have
your account pipeline create it, before turning this on.

`enable_deny_bedrock_global_cross_region_inference` is off by default.
Before turning it on, search CloudTrail for Bedrock calls whose model ID
starts with `global.`; those workloads are denied once it's on. With the
core `region-restriction` bundle attached, global profiles are already
denied, because Bedrock checks them with `aws:RequestedRegion` set to
`unspecified`. In GovCloud, a `region-restriction` bundle that allows only
one GovCloud region also denies `us-gov.*` profiles, which route to both
regions (seen live on 2026-12-07).

`enable_restrict_bedrock_foundation_models` is off by default — turn it
on only after populating `allowed_bedrock_model_patterns`, or you'll
block all Bedrock usage in the account. It restricts `bedrock:InvokeModel*`
(InvokeModel, InvokeModelWithResponseStream, the bidirectional stream, and
Converse/ConverseStream, which authorize as `InvokeModel*`).

Known gap: batch inference (`bedrock:CreateModelInvocationJob`) is not
covered by the model allow-list. The resources Bedrock authorizes that
call against could not be verified offline, and a `NotResource` deny that
gets them wrong would block batch jobs on approved models. Restrict batch
inference through IAM or a separate SCP if you need to.

## SCPs per target

Each policy this module enables is its own SCP, attached directly to every
target in `target_ids`: three by default, seven with every option on. AWS
allows 10 SCPs attached directly to one target (5 before May 2026; the
same 10 applies in AWS GovCloud (US), checked 2026-12-07), and
FullAWSAccess usually takes one. This module does not check that limit; an
attachment over it fails at apply.

With `scp-baseline` on the same targets (up to four bundles), every
option on both sides is 7 + 4 + FullAWSAccess = 12, over the limit. Keep
the total at or under 10: turn off policies you do not need, attach one
module at a parent OU instead, or set `scp-baseline`'s
`other_scps_per_target` to FullAWSAccess plus this module's enabled
policies (for example 4 with the defaults) so its plan refuses to go over
`max_scps_per_target`. Neither module can see the other's attachments, so
that count is kept by hand.
