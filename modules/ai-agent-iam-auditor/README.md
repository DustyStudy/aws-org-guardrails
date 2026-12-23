# ai-agent-iam-auditor (Terraform)

Scans every IAM role's trust policy for AI/agent service principals
(Bedrock, Bedrock AgentCore, SageMaker, Amazon Q) on a schedule, and for any matching role,
flags overly-broad attached/inline permissions. **Detective only** — never
modifies anything.

## The risk this targets

Agentic AI workflows often get built by handing the agent's execution
role broad permissions "to get it working." That's a much larger blast
radius than a human operator with the same role, because the agent can be
steered — via prompt injection, a bad task description, or an overzealous
framework default — into calling any API the role permits, at machine
speed, with no human in the loop.

## How it works

There are two independent discovery paths, because they catch different roles:

**1. Trust-policy scan**
1. A scheduled EventBridge rule (default: daily, via `schedule_expression`)
   invokes the Lambda.
2. The Lambda lists every IAM role and checks each one's trust policy for
   a `Principal.Service` matching `ai_service_principals`.

**2. Bedrock Agent action-group scan**
3. Separately, the Lambda lists every Bedrock Agent and, for each one's
   `DRAFT` version, lists its action groups. Each action group backed by
   a Lambda executor has that Lambda's execution role resolved and added
   to the scan. This matters because an Agent's *own* role is often
   fairly narrow, but its action groups hand real execution off to
   separate Lambda functions — and those Lambdas' execution roles are
   trusted by `lambda.amazonaws.com`, not Bedrock, so they're invisible
   to the trust-policy scan even though they're what actually runs when
   the agent decides to act. Set `check_bedrock_agent_action_groups = false`
   to disable this path.

**Both paths converge on the same check:** for every discovered role, the
Lambda inspects attached managed and inline policies for a full
wildcard action, a service-wide wildcard on one of
`sensitive_wildcard_services` or one of `sensitive_unscoped_actions`
allowed on every resource of a type (`*`, `arn:aws:s3:::*`, `key/*`) or
with `NotResource`, or the
`AdministratorAccess` managed policy. Any role with findings is included
in a single SNS summary, noting how it was discovered.

## Bedrock AgentCore execution roles

Code running in an AgentCore agent can read its own execution role's
credentials from the metadata service, so anyone who can steer the agent
holds that role. Zenity Labs' AgentCorruption research
([overview](https://labs.zenity.io/post/agentcorruption-how-a-single-prompt-collapsed-the-entire-cloud-security-model),
[role detail](https://labs.zenity.io/post/agentcorruption-one-role-to-rule-them-all),
2026-10-08) used a default role that allowed
`bedrock-agentcore:InvokeAgentRuntime` on `runtime/*` and `ListEvents` and
`CreateEvent` on `memory/*` to invoke every agent in the account and
region, read their conversations and write to their memory. AWS narrowed
the default role in September 2026; neither post says roles created
before that were changed.

The auditor finds roles trusted by `bedrock-agentcore.amazonaws.com` and
flags any `sensitive_unscoped_actions` entry allowed on `*` or on a
resource that names only a type (`runtime/*`, `memory/*`, `secret:*`). A
resource scoped to the agent's own names (`runtime/my-agent-*`,
`secret:my-agent/*`) is not flagged. Fix a finding by replacing the
wildcard with the agent's own runtime, memory and secret ARNs.

NIST SP 800-53 Rev5: AC-6, AC-6(1), AC-2(7), CA-7.

If any IAM, Bedrock Agents or Lambda read fails, the run sends a separate
"AI agent IAM audit INCOMPLETE" notification listing what it could not read,
and the result has `"complete": false`. A run with no findings is only a
clean bill of health when it is complete.

If publishing to SNS fails, the invocation fails, so the error shows up in
Lambda errors, retries and the dead-letter queue instead of a silent
success. A message in the dead-letter queue raises the `dlq_not_empty`
alarm (see Failure alerts). A summary that would exceed SNS's 256 KB limit is truncated with a
note; every flagged role is also logged to the function's CloudWatch log
group.

Upgrade notes: the audit Lambda's role gains read access
(`iam:GetPolicy`, `iam:GetPolicyVersion`) to the account's customer-managed
policies, and the first run after upgrade can report roles it did not
report before. Nothing is denied or changed in the audited account. To
turn the new rules off, set `sensitive_unscoped_actions = []` and remove
`bedrock-agentcore.amazonaws.com` from `ai_service_principals`;
customer-managed policies are still evaluated by the older rules.

## Limits: a heuristic, not an access analysis

`audit_ai_agent_iam_roles.py` matches a few known-bad statement shapes. It
does not compute what a role can actually do, so a clean run does not mean
a role cannot escalate. It misses, among others:

- **Partial wildcards on a sensitive service.** The service-wide rule
  fires on `iam:*`, not on `iam:Put*`, `iam:*Policy` or `s3:*Object`.
  Partial wildcards are caught only where they match an entry in
  `sensitive_unscoped_actions`.
- **IAM write actions that grant more.** `iam:PutRolePolicy`,
  `iam:AttachRolePolicy`, `iam:CreatePolicyVersion` and the user and group
  equivalents are not flagged unless they come from `iam:*` or are listed
  in `sensitive_unscoped_actions`.
- **Combinations.** `iam:PassRole` together with `lambda:CreateFunction`
  (or `UpdateFunctionCode`), `ec2:RunInstances`, `glue:CreateDevEndpoint`
  and similar is an escalation path even when each statement looks narrow.
  Statements are judged one at a time.
- Conditions, permissions boundaries, SCPs and resource policies, which
  can make a flagged statement harmless or an unflagged one dangerous.

To widen the net, add the actions that matter to you (for example
`iam:PutRolePolicy`, `iam:AttachRolePolicy`, `iam:PassRole`) to
`sensitive_unscoped_actions`. For a full answer, run IAM Access Analyzer
unused-access and policy checks, or a graph tool such as PMapper, on the
roles this auditor reports.

## Usage

```hcl
module "ai_agent_iam_auditor" {
  source = "github.com/DustyStudy/aws-org-guardrails//modules/ai-agent-iam-auditor"

  notification_email = "you@example.com"
}
```

Requires `hashicorp/aws` 6.x (`>= 6.0, < 7.0`) and the `hashicorp/archive` provider.

[Live-tested in GovCloud](../../docs/PROOF.md#run-5-2026-12-23-bedrock-api-keys-and-the-lambda-modules-in-govcloud),
except the Bedrock Agent action-group scan. ARNs use the current
partition, and a mocked `terraform test` run renders the module for
`aws-us-gov`/`us-gov-west-1`. In `aws-us-gov` the Lambda sets
`AWS_USE_FIPS_ENDPOINT=true`, so its IAM, Lambda, Bedrock Agents and SNS
calls use the FIPS endpoints. If a region has no FIPS endpoint for Bedrock
Agents, the action-group scan fails and the run is reported INCOMPLETE; set
`check_bedrock_agent_action_groups = false` there. The
`bedrock-agentcore.amazonaws.com` and `q.amazonaws.com` defaults match
nothing where those services are not offered.

New accounts can start with a Lambda concurrency limit of 10, and Lambda
then rejects any reservation. Check with
`aws lambda get-account-settings --query AccountLimit.ConcurrentExecutions`;
if it is 10, set `reserved_concurrent_executions = null` or raise the quota.

## Inputs

| Name | Description | Default |
|---|---|---|
| `name_prefix` | Prefix for all resource names | `ai-agent-iam-auditor` |
| `notification_email` | Email to subscribe to the SNS topic (optional) | `""` |
| `schedule_expression` | EventBridge schedule | `rate(1 day)` |
| `ai_service_principals` | Trust-policy service principals treated as "AI/agent" | Bedrock, Bedrock AgentCore, SageMaker, Q, Q Business |
| `sensitive_wildcard_services` | Service prefixes, in any case, where `<service>:*` is flagged when allowed on every resource of a type (`*`, `arn:aws:s3:::*`, `key/*`) or with `NotResource` | iam, ec2, s3, kms, organizations, sts |
| `sensitive_unscoped_actions` | Actions flagged when allowed on every resource of their type | AgentCore invoke, memory and API-key actions, `secretsmanager:GetSecretValue` |
| `check_bedrock_agent_action_groups` | Also audit Bedrock Agent action-group Lambda roles | `true` |
| `code_signing_config_arn` | ARN of an existing code-signing config (optional) | `null` |
| `reserved_concurrent_executions` | Reserved Lambda concurrency; `null` for none | `2` |

## Failure alerts

Two CloudWatch alarms notify this module's SNS topic:

- `lambda_errors` fires on any failed attempt (the Lambda's `Errors`
  metric), including an alert that failed to send after a successful fix.
  In that case the async retry finds everything compliant and succeeds,
  so nothing reaches the dead-letter queue.
- `dlq_not_empty` fires when the KMS-encrypted dead-letter queue holds a
  message: a run that failed all of Lambda's async retries. It also covers
  invocations that never ran (for example throttled ones), which `Errors`
  does not count.

Because the topic is encrypted with the module's KMS key, the key policy
lets `cloudwatch.amazonaws.com` use it (this account only), and the topic
policy lets only these two alarms publish as CloudWatch, as
[AWS describes for encrypted topics](https://repost.aws/knowledge-center/cloudwatch-configure-alarm-sns).
After fixing the cause, inspect and purge the DLQ so its alarm resets.

Both alarms publish to the same topic, so if the topic itself is broken
(deleted, its key disabled, or its policy changed) neither can deliver.
Check the alarm state in the CloudWatch console if alerts go quiet.

## Outputs

| Name | Description |
|---|---|
| `lambda_function_arn` | ARN of the auditor Lambda |
| `sns_topic_arn` | ARN of the SNS notification topic |
| `dead_letter_queue_arn` | ARN of the Lambda's dead-letter queue (alarmed: see Failure alerts) |

## Notes

- The Bedrock Agent action-group scan only checks each agent's **`DRAFT`**
  version. A production agent invoked via an alias pointing at a
  different, published version could have action groups the DRAFT
  version doesn't reflect — a known scope limitation. If your org
  publishes agent versions independently from DRAFT and wants this
  covered, extend the Lambda to also call `ListAgentAliases`/
  `GetAgentVersion` for each alias's target version.
- AWS-managed, customer-managed and inline policies are evaluated.
  `Condition` blocks are not, so a statement that a condition narrows can
  still be reported.
- A type-wide resource is `*` or one type followed by a wildcard. A
  wildcard deeper in a nested resource path (for example under an
  AgentCore token vault) is not reported. S3 bucket ARNs have no type:
  `arn:aws:s3:::my-bucket/*` is one bucket's objects and is not reported;
  `arn:aws:s3:::*/*` (objects in every bucket) is. `sts:*` is also checked
  against IAM role ARNs, the resources of `sts:AssumeRole`.
- AgentCore roles are found by trust policy only. An agent whose role
  trusts a principal outside `ai_service_principals` is not audited.
- Purely additive to [`ai-ml-guardrails`](../ai-ml-guardrails/): the SCPs
  govern what AI services can do account-wide; this audits what specific
  agent roles can do, which SCPs generally can't see into.
- False positives are expected — the point is visibility, not a hard gate.
