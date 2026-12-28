# What the guardrails enforce

The modules, the default SCP statements, the permissions boundary and the
AI/ML guardrails. For why they are built this way see [DESIGN.md](DESIGN.md),
for the NIST SP 800-53 Rev5 mapping see [CONTROLS.md](CONTROLS.md), and for
what they do not cover see [LIMITS.md](LIMITS.md).

## Baseline modules

| Module | Where it runs | What it does |
|---|---|---|
| [`policies`](../modules/policies) | Offline, without an AWS provider | Renders SCP bundles and the permissions boundary as JSON. |
| [`scp-baseline`](../modules/scp-baseline) | Management account or delegated policy administrator | Attaches bundles to roots, OUs, or accounts. Checks the per-target SCP quota at plan time (default 5, configurable with `max_scps_per_target`). |
| [`permission-boundary`](../modules/permission-boundary) | Each target member account | Creates the boundary policy for delegated IAM. |
| [`identity-center`](../modules/identity-center) | IAM Identity Center instance | Creates permission sets, policy attachments and assignments. Each permission set requires a boundary unless explicitly exempted. |

## SCP bundles

Four SCP bundles, so FullAWSAccess still fits in the original 5-per-target limit. With every option on and the tests' exempt-role list, each bundle stays under the original 5,120 characters in both partitions; every extra exempt ARN adds to that, so a long exempt list can pass it. AWS raised both limits (10 and 10,240) in May 2026. `scp-baseline` checks the size at plan time (`max_scp_characters`, default 10,240; set 5,120 where the old limit applies).
Every statement is a Deny. Most carry an exemption for a short list of roles
(break-glass and the security pipeline) so the owners can still repair what
the guardrail protects.

| Bundle | Statement | Exempt roles apply? |
|--------|-----------|:---:|
| `core` | Deny `organizations:LeaveOrganization` | No |
| | Deny region opt-in and opt-out | Yes |
| | Deny everything to the member account root user (this statement leaves out centralized root access sessions from `sts:AssumeRoot`) | No |
| | Deny creating, changing or passing protected roles (`OrganizationAccountAccessRole`, `security-*`); every exempt role must be protected | Yes |
| | Deny creating or changing customer managed policies named with a protected prefix; name policies attached to protected roles that way | Yes |
| | Deny changing existing SAML and OIDC identity providers that protected roles may trust (EKS cluster OIDC providers are left out) | Yes |
| | Deny creating IAM users, access keys, console passwords, SSH public keys and signing certificates, or changing their status (reactivation; deactivation needs an exempt role) (optional, on by default). Also stops "Allow password recovery" for a member account's root user, with no exemption | Yes |
| | Deny creating or resetting service-specific credentials: Bedrock API keys, CodeCommit Git credentials, Keyspaces passwords (optional, off by default) | Yes |
| | Deny every Amazon SES action to IAM users (optional, off by default; listed SMTP users keep it) | Own user list |
| | Deny every action to EC2 instance role credentials used outside the instance's own VPC endpoints and the listed egress ranges (optional, off by default) | Yes |
| `security-services` | Deny stopping or changing CloudTrail trails, CloudTrail Lake event data stores, Insights, and AWS Config recording, delivery channels, aggregators and retention, and deleting Config rules and conformance packs | Yes |
| | Deny disabling or muting GuardDuty (suppression filters, archiving findings, trusted IP and entity lists, threat-intel sets, publishing destinations, malware protection plans, member monitoring, protection features and the organization configuration), Security Hub (members, single controls, automation rules, updating findings, cross-Region aggregators, product finding imports, the organization configuration and configuration policies) and Access Analyzer (archive rules, updating findings and analyzers) | Yes |
| `data-and-compute` | Deny disabling EBS encryption by default or changing its default KMS key | Yes |
| | Deny changing the account-level S3 Block Public Access | Yes |
| | Deny launching instances without IMDSv2 | No |
| | Deny launching instances with an IMDS hop limit other than 1, so bridge-networked containers cannot fetch the instance role's credentials (optional, off by default; Auto Scaling and EKS managed node group launches are not covered) | Yes |
| | Deny changing instance metadata options on running instances unless the change keeps IMDSv2 required (and, with the hop-limit option, keeps the hop limit at 1) | Yes |
| | Deny RAM resource shares that allow principals outside the organization, and adding to existing ones | Yes |
| `region-restriction` | Deny regional services outside `allowed_regions` (global services carved out; optional) | Yes |

More opt-in statements, all off by default, are inputs of the
[`policies`](../modules/policies/README.md#inputs) module: instance
termination and stop protection, backup destruction, Session Manager
preferences, tagged KMS keys used from outside the organization's network,
Athena and EMR buckets owned outside the organization, and source ranges for
outside vendors.

## Permissions boundary

The **permissions boundary** caps what delegated principals (roles created by
application teams and pipelines) can do:

- Any role or user they create must carry the same boundary.
- They cannot remove the boundary or edit the boundary policy.
- They can only create, change (including session duration and tags), re-bound or `PassRole` roles under a delegated path (`/workload/` by default).
- They can only change IAM users and customer managed policies (new versions, deletion) under the same path, so they cannot take over an existing user or rewrite a policy attached to an admin role. IAM groups are out of bounds entirely.
- They cannot change the policies or trust policy of any role or user that does not carry this boundary, even under the delegated path. `PassRole` and access-key creation cannot be checked that way, so keep only bounded principals under the delegated path.
- They can only create service-linked roles for a listed set of services.
- They cannot change or delete existing SAML and OIDC identity providers, which admin roles may trust. Creating new ones stays open (EKS IRSA needs it).
- Organizations and account settings (including the IAM password policy, account alias and STS token settings) are out of bounds.

The boundary contains no account IDs (resource ARNs use `*`, and the
boundary check uses `${aws:PrincipalAccount}`), so one rendered document
works in every account.

## AI and ML guardrails

Preventive SCPs, detective audits, auto-remediation and cost controls for
Amazon Bedrock, Bedrock Agents and SageMaker. These came from the
former `aws-ai-guardrails` repo, history included.

```mermaid
flowchart TB
  subgraph prevent["Prevent: management account"]
    SCP["ai-ml-guardrails<br/>SCPs on OUs or accounts"]
  end
  subgraph detect["Detect: workload account"]
    AUD["ai-agent-iam-auditor<br/>over-permissioned agent roles"]
    COST["bedrock-cost-guardrails<br/>budget and anomaly alerts"]
  end
  subgraph fix["Remediate: workload account"]
    LOG["bedrock-logging-enforcement<br/>restores invocation logging"]
    NB["sagemaker-notebook-exposure<br/>locks down exposed notebooks"]
  end
  AI["Bedrock, Bedrock Agents, SageMaker"]
  SNS["SNS alerts"]
  prevent -- "deny risky changes" --> AI
  detect -- "scan" --> AI
  fix -- "put settings back" --> AI
  detect --> SNS
  fix --> SNS
```

The SCPs stop the risky change before it happens: turning off invocation
logging, deleting a Guardrail, calling an unapproved model, or opening a
notebook to the internet. The workload-account modules catch what an SCP
can't express and report it, or put it back. `claude-apps-gateway` is a
separate reference deployment and is not shown.

| Module | Type | What it does |
|---|---|---|
| [`ai-ml-guardrails`](../modules/ai-ml-guardrails) | Preventive | SCPs protecting Bedrock logging and Guardrails, an optional model allow-list, an optional deny of Bedrock to IAM users (LLMjacking), an optional deny of SageMaker default buckets owned outside the org (bucket sniping), an optional deny of Bedrock global cross-Region inference, and SageMaker notebook lockdown |
| [`bedrock-logging-enforcement`](../modules/bedrock-logging-enforcement) | Auto-remediation | Re-enables Bedrock invocation logging if it's disabled |
| [`ai-agent-iam-auditor`](../modules/ai-agent-iam-auditor) | Detective | Flags over-permissioned IAM roles trusted by AI services (including Bedrock AgentCore) or behind Bedrock Agent action groups |
| [`bedrock-cost-guardrails`](../modules/bedrock-cost-guardrails) | Detective | Budget ceiling and anomaly detection on Bedrock spend |
| [`sagemaker-notebook-exposure`](../modules/sagemaker-notebook-exposure) | Auto-remediation (partial) | Stops SageMaker notebooks with internet or root access enabled and disables root access; a notebook with direct internet access is kept stopped and flagged for recreation, since that setting cannot be changed in place |
| [`claude-apps-gateway`](../modules/claude-apps-gateway) | Reference | Deployment reference for the Claude apps gateway on AWS |

Each module's README covers its inputs and deployment. The standalone SCP
JSON in [`policies/ai-ml-guardrails/`](../policies/ai-ml-guardrails) works
without Terraform. What is and isn't verified: [PROOF-AI-ML.md](PROOF-AI-ML.md).
