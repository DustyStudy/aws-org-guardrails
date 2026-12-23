# ai-ml-guardrails

A library of preventive Service Control Policies for AI/ML workloads on
AWS: protecting Bedrock's audit trail, optionally restricting which
foundation models can be invoked, and locking down SageMaker notebook
instances. Use the standalone JSON, or deploy and attach it via
[`modules/ai-ml-guardrails`](../../modules/ai-ml-guardrails/).

## Policies included

| File | What it denies |
|---|---|
| `deny-disable-bedrock-logging-and-guardrails.json` | Deleting or (outside the roles you list) reconfiguring Bedrock model invocation logging, or deleting a Bedrock Guardrail |
| `restrict-bedrock-foundation-models.json` | Invoking any Bedrock foundation model not on your allow-list, on the `bedrock-runtime` and `bedrock-mantle` endpoints (one list each) |
| `deny-bedrock-long-term-credentials.json` | Bedrock model discovery, model access and invocation by IAM users (access keys, console passwords, Bedrock API keys), on both the `bedrock` and `bedrock-mantle` endpoints |
| `deny-bedrock-global-cross-region-inference.json` | Bedrock inference through a global cross-Region inference profile (`global.*`), which can route to any commercial Region |
| `deny-sagemaker-default-bucket-outside-org.json` | Reading or writing objects in a bucket named like the SageMaker SDK default bucket (`sagemaker-<region>-<account-id>`) that is owned outside your organization |
| `lockdown-sagemaker-notebooks.json` | SageMaker notebooks with direct internet access, root access enabled, or no VPC, and notebook lifecycle configuration writes outside `security-*` roles |
| `require-sagemaker-encryption.json` | SageMaker notebooks, and training, tuning, processing, transform and Autopilot jobs, that don't specify a KMS key |

## Why these specifically

- **Bedrock invocation logging** is your only audit trail of what prompts
  and completions actually went through your models — without it, an
  incident involving a leaked prompt or a jailbroken agent is nearly
  unreconstructable after the fact. This SCP denies deleting the logging
  configuration. Reconfiguring it (pointing it at another bucket, or
  dropping text delivery) is the same
  `PutModelInvocationLoggingConfiguration` call the enforcement Lambda
  needs, so that deny names the roles still allowed to make it. By default
  only roles under the `security-` prefix may, which the `scp-baseline`
  core bundle protects from being created or re-trusted by account admins;
  the [`bedrock-logging-enforcement`](../../modules/bedrock-logging-enforcement/)
  Lambda role is named under it. Change the list with
  `bedrock_logging_admin_role_arns` (Terraform, which rejects names
  outside `protected_role_name_prefixes`) or edit the JSON; never list a
  role an account admin can change. An empty list turns the Put deny off,
  so anyone with IAM permission can redirect logging until the
  enforcement Lambda's next run. Check CloudTrail for
  `PutModelInvocationLoggingConfiguration` callers first: any that are not
  `security-*` roles are denied once this is attached. NIST 800-53
  Rev5: AU-9, AU-12.
- **Bedrock Guardrails** (content filtering, PII redaction, topic
  restrictions) are easy to configure and easy to quietly delete later.
  This denies the delete.
- **A foundation-model allow-list** matters for cost control and data
  governance — without one, anyone with `bedrock:InvokeModel` can call
  *any* model available in the account/region, including ones your org
  hasn't reviewed for data-handling terms. **This one is off by default** —
  turn it on only after populating `AllowedBedrockModelPatterns`/
  `allowed_bedrock_model_patterns` with the models you've actually
  approved, or you'll block all Bedrock usage in the account.
- **No Bedrock for IAM users** blocks LLMjacking with leaked long-term
  keys. Credential marketplaces validate stolen AWS keys with
  `GetCallerIdentity`, then `ListFoundationModels` and bursts of
  `InvokeModel` across Regions in under a minute
  ([Datadog Security Labs, 2026-09-18](https://securitylabs.datadoghq.com/articles/attacker-infrastructure-but-vibe-coded/)).
  In the case [FortiGuard Labs analysed](https://www.fortinet.com/blog/threat-research/someone-else-is-using-your-ai),
  a long-lived admin key created a new IAM user, subscribed to models and
  ran up inference cost. This week's AI coding-agent bugs (Kiro
  [CVE-2026-95985](https://aws.amazon.com/security/security-bulletins/2026-117-aws/),
  OpenCode [GHSA-632h-h47v-g4x4](https://securitylabs.datadoghq.com/articles/opencode-upgrade-remote-code-execution/))
  are one more way those keys leave a laptop. The deny keys on
  `aws:PrincipalType` `User` and `FederatedUser`: IAM users, and the
  sessions an IAM user key mints with `sts:GetFederationToken` (including
  those of an exempt user). Roles and Identity Center sessions are
  untouched. **Off by default**:
  check CloudTrail for Bedrock events with `userIdentity.type = IAMUser`
  first, and carve out any legacy integration with
  `bedrock_iam_user_exempt_principal_arns` while it moves to a role.
  NIST 800-53 Rev5: AC-2, AC-6, IA-2, IA-5.
- **No global cross-Region inference** keeps Bedrock traffic inside the
  Regions you chose. A `global.*` inference profile routes each request to
  any supported commercial Region worldwide, which breaks a US-only data
  boundary, and it gives a stolen key the most quota: in [Wiz, 2026-10-30](https://www.wiz.io/blog/black-october-for-ai-developer-platforms), the key
  allowed `global.*` kept about 90% of attacker calls working for hours,
  while the `us.*`-only key was mostly throttled. Bedrock authorizes a
  global call against a Region-agnostic foundation-model ARN with
  `aws:RequestedRegion` set to `unspecified`, and this SCP (from the
  [Bedrock user guide](https://docs.aws.amazon.com/bedrock/latest/userguide/global-cross-region-inference.html), with `arn:*` for every partition) denies that combination.
  Geographic profiles such as `us.*` are not affected. The core
  `region-restriction` bundle already denies global profiles as a side
  effect, since `unspecified` is never an allowed Region; this policy keeps
  the control explicit if that bundle is off or changes. **Off by
  default**: search CloudTrail for Bedrock calls whose model ID starts with
  `global.` first. GovCloud has no global profiles, so it changes nothing
  there. NIST 800-53 Rev5: AC-4, SC-7, SA-9(5), CM-7.
- **No SageMaker default bucket outside the org** closes bucket sniping
  of the SageMaker Python SDK. `default_bucket()` names the bucket
  `sagemaker-<region>-<account-id>` and, before 2.257.3 (V2) and 3.10.0
  (V3), never checked who owns it. Someone who creates that name first in
  their own account receives your uploaded training code, can replace it,
  and your job then runs their code with its execution role
  ([AWS bulletin 2026-142-AWS, CVE-2026-112408, 2026-10-21](https://aws.amazon.com/security/security-bulletins/2026-142-aws/)).
  Upgrading the SDK is the fix; this SCP stops unpatched notebooks,
  forks and pipelines from talking to a look-alike bucket. It keys on
  `aws:ResourceOrgID`, so your own default buckets keep working, and the
  resource pattern (`sagemaker-*-?-????????????`: a Region ending in
  `-<digit>`, then a 12-digit account ID) leaves AWS-owned sample buckets
  such as `sagemaker-sample-files` alone. **Off by default**: before
  turning it on, check S3 data events for default-bucket names owned by an
  account outside the organization, for example a partner's shared bucket.
  NIST 800-53 Rev5: AC-3, AC-4, SC-7, SR-11.
- **SageMaker notebook lockdown** closes the single most common SageMaker
  misconfiguration: a notebook instance with `DirectInternetAccess`
  enabled sitting outside a VPC, reachable from the internet, often with
  root access too — effectively an unmanaged EC2 instance with AWS
  credentials attached. Both settings default to `Enabled` when a create
  request leaves them out, so `CreateNotebookInstance` must pass
  `DirectInternetAccess=Disabled` and `RootAccess=Disabled` explicitly.
  A notebook lifecycle script runs as root whatever `RootAccess` says, so
  creating or updating one is limited to `security-*` roles.

## Using the raw JSON directly

```bash
aws organizations create-policy \
  --name lockdown-sagemaker-notebooks \
  --type SERVICE_CONTROL_POLICY \
  --content file://policies/ai-ml-guardrails/lockdown-sagemaker-notebooks.json

aws organizations attach-policy \
  --policy-id p-xxxxxxxx \
  --target-id ou-xxxx-xxxxxxxx
```

## Using Terraform

```hcl
module "ai_ml_guardrails" {
  source = "github.com/DustyStudy/aws-org-guardrails//modules/ai-ml-guardrails"

  target_ids                                = ["ou-abcd-11111111", "123456789012"]
  enable_restrict_bedrock_foundation_models = true
  allowed_bedrock_model_patterns            = ["anthropic.claude*", "amazon.titan*"]
  allowed_bedrock_mantle_model_patterns     = ["anthropic.claude*"] # null (default) leaves bedrock-mantle unrestricted
}
```

## Notes

- The allow-list is enforced against `foundation-model` ARNs. Calls made
  through a cross-region or application inference profile (e.g.
  `us.anthropic.*`) are also authorized against the underlying model ARN,
  so inference-profile ARNs are permitted and the model allow-list still
  applies. Custom and provisioned models are *not* exempted; add their
  ARNs to the `NotResource` list if you use them.
- A cross-region inference profile is also checked against the
  foundation-model ARN in every Region it can route to, so any
  region-restriction SCP must allow all of them. In AWS GovCloud (US) the
  profiles are named `us-gov.<model>` (for example
  `us-gov.anthropic.claude-sonnet-4-5-20250929-v1:0`) and route between
  us-gov-west-1 and us-gov-east-1, so allow both Regions. There are no
  `global.*` or `us-gov.amazon.*` profiles there (checked 2026-12-07);
  Amazon models such as `amazon.titan-embed-text-v2:0` are invoked by
  model ID.
- The allow-list denies `bedrock:InvokeModel*`, which covers `InvokeModel`,
  the response and bidirectional streams, and `Converse`/`ConverseStream`.
  Batch inference (`CreateModelInvocationJob`) is not covered.
- The `bedrock-mantle` endpoint has its own IAM prefix and model IDs, so it
  has its own list, matched against `bedrock-mantle:Model`. An ID there can
  differ from the `bedrock-runtime` one: `anthropic.claude-haiku-4-5`, not
  `anthropic.claude-haiku-4-5-20251001-v1:0`
  ([Bedrock user guide](https://docs.aws.amazon.com/bedrock/latest/userguide/model-access.html)).
  The JSON always includes this statement: fill in its two placeholders, or
  every model on that endpoint is denied. Remove the statement if you do not
  want to restrict the endpoint. In Terraform it is opt-in through
  `allowed_bedrock_mantle_model_patterns`. It covers `CreateInference`,
  `CountTokens` and `CreateFineTuningJob`, the only actions that carry the
  key; a request without the key is denied.
- Bedrock foundation models are versioned and updated by AWS regularly -
  review `AllowedBedrockModelPatterns` periodically so a new model your
  teams need isn't silently blocked.
- These SCPs only govern the AWS-API surface (creating/invoking
  resources). They say nothing about what an agent *does* once it has
  valid credentials and a broad IAM role — see
  [`ai-agent-iam-auditor`](../../modules/ai-agent-iam-auditor/) for detecting
  over-permissioned agent roles, which is the complementary risk.
- `deny-bedrock-long-term-credentials` does not cover the management
  account (SCPs never do) or `aws-marketplace:Subscribe`, which is used for
  more than Bedrock. Pair it with the `DenyIamUserCredentials` statement in
  [aws-org-guardrails](https://github.com/DustyStudy/aws-org-guardrails) so
  new IAM users and keys can't be created in the first place.
- As with all SCPs, test in a non-production OU first — especially the
  model allow-list, which is an all-or-nothing gate once enabled.
