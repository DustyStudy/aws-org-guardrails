# aws-org-guardrails

[![CI](https://github.com/DustyStudy/aws-org-guardrails/actions/workflows/ci.yml/badge.svg)](https://github.com/DustyStudy/aws-org-guardrails/actions/workflows/ci.yml)
[![Security Scan](https://github.com/DustyStudy/aws-org-guardrails/actions/workflows/security-scan.yml/badge.svg)](https://github.com/DustyStudy/aws-org-guardrails/actions/workflows/security-scan.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/DustyStudy/aws-org-guardrails/badge)](https://scorecard.dev/viewer/?uri=github.com/DustyStudy/aws-org-guardrails)

Terraform modules for AWS Organizations guardrails: service control policies,
a permissions boundary for delegated IAM, and IAM Identity Center permission
sets that carry that boundary, plus [AI and ML guardrails](#ai-and-ml-guardrails)
for Bedrock and SageMaker. The policies use partition-aware ARNs. Live
deployment tests ran in commercial AWS and in a GovCloud (US) organization.
[Verification scope](#status-and-limits).

**At a glance**

- **Problem:** SCPs and permission boundaries are JSON that fails silently. A
  typo in a condition key, a hard-coded `arn:aws:` in a GovCloud org, or a
  missing global-service carve-out does not error. It just stops protecting
  anything, or breaks IAM for everyone.
- **Approach:** render the policies from Terraform, then test them as
  *behavior*. The test suite evaluates the exact JSON Terraform produces
  against requests such as "a workload role calls `cloudtrail:StopLogging`"
  and asserts the outcome. Plan-time `terraform test` covers inputs,
  AWS limits and wiring.
- **Result:** as of v0.7.0, 632 Python tests (policy behavior, the evaluator's own
  semantics, the AI/ML Lambdas and the validation script) and 153 `terraform test`
  runs across all eleven modules, each module with an `aws-us-gov` case.
  IAM Access Analyzer reports no blocking findings on the default and
  all-options renders in both the commercial and GovCloud partitions
  ([latest results](#latest-test-results)). [Deployed to a real commercial
  organization and probed with 62 live probes over two runs](docs/PROOF.md),
  all matching, after the first run exposed two defects the static checks
  missed. [Deployed again in a GovCloud organization and probed with 61 live
  probes and 6 read-backs](docs/PROOF.md#run-4-2026-12-07-govcloud), all matching, after the
  GovCloud test found a module that could not be planned in `aws-us-gov`
  and an AWS behavior worth knowing: a one-region region restriction
  denies `us-gov.*` cross-region inference. [Bedrock API keys and the three
  Lambda modules](docs/PROOF.md#run-5-2026-12-23-bedrock-api-keys-and-the-lambda-modules-in-govcloud)
  were live-tested in GovCloud on 2026-12-23. The module tests run against the
  oldest and newest supported Terraform on every push. Mutation checks confirm
  the suite catches an inverted exemption, a hard-coded partition, an
  unscoped IMDSv2 rule and a missing global-service carve-out
  ([details](docs/DESIGN.md#how-the-tests-were-checked)). How the SCPs are
  rolled out and owned, with a live canary and expiring exception:
  [docs/ROLLOUT.md](docs/ROLLOUT.md).

## How it fits together

A two-minute film on how the policies are tested, attached and proven live (synthetic narration, transcript below):

https://github.com/user-attachments/assets/aed93240-013d-4d83-88b5-8c642314b6d0

<details>
<summary>Transcript</summary>

One account becomes ten. Then a hundred. More teams. More people with admin rights.

Then one call, in one account. `StopLogging`. And its audit trail goes dark.

The usual answer is a policy. But policies can fail silently. One wrong word in a condition, and there's no error. It just stops protecting you.

This is AWS Org Guardrails. Terraform modules for service control policies, a permissions boundary, and Identity Center permission sets that carry it.

The difference? These policies are tested as behavior. Terraform renders the exact JSON. The test suite asks: what if a workload role calls `StopLogging`? Denied.

Now, the broken policy. The call gets through, so the test fails. Before anything is attached.

Attach it to an organizational unit, and every account beneath it is covered. At once.

Stop CloudTrail? Denied. Delete GuardDuty? Denied. Create an access key? Denied. Open up S3? Denied. Launch without IMDSv2? Denied.

Most rules exempt only the roles you name, so they can still make repairs.

App teams still create their own roles. But every role must carry the same boundary. And they can't take it off.

AI gets guardrails too. Protect Bedrock logging. Allow only the models you approve. And lock down SageMaker notebooks.

And it's tested live. Thirty-one of thirty-one probes matched in commercial AWS. Sixty-nine of sixty-nine in GovCloud. Early attempts exposed real defects. Those are fixed.

Start with a sandbox OU. And remember, SCPs never apply to the management account.

AWS Org Guardrails. Free, and open source. Set the rule once. Cover every account beneath it.

On-screen notes: the model allow-list is optional and off by default. The IMDSv2 launch rule exempts no one. The two counts are the final results of separate runs, and not every statement or module is live-tested: `claude-apps-gateway` and `bedrock-cost-guardrails` have never been deployed ([docs/PROOF.md](docs/PROOF.md)).

</details>

```mermaid
flowchart TB
  subgraph render["modules/policies: renders JSON offline, no AWS provider"]
    SCP["4 SCP bundles<br/>core, security-services,<br/>data-and-compute, region-restriction"]
    PB["Permissions boundary"]
  end
  TESTS["Tests on the rendered JSON<br/>pytest behavior tests (iam_eval.py)<br/>IAM Access Analyzer"]
  SCP --> TESTS
  PB --> TESTS
  SCP --> SB["modules/scp-baseline<br/>attaches bundles, checks SCPs per target"]
  PB --> PBM["modules/permission-boundary<br/>creates the policy in a member account"]
  PB --> IC["modules/identity-center<br/>permission sets must carry the boundary"]
  subgraph org["AWS Organization"]
    OU["Root, OUs, member accounts"]
    WR["Roles created by app teams<br/>under /workload/"]
  end
  SB -- "Deny statements,<br/>listed exempt roles skip most" --> OU
  PBM --> WR
  IC -- "bounded access for people" --> OU
```

The tests run against the exact JSON Terraform will deploy, so a broken
condition key or a hard-coded partition fails CI before anything is
attached.

## Modules

| Module | Where it runs | What it does |
|---|---|---|
| [`policies`](modules/policies) | Offline, without an AWS provider | Renders SCP bundles and the permissions boundary as JSON. |
| [`scp-baseline`](modules/scp-baseline) | Management account or delegated policy administrator | Attaches bundles to roots, OUs, or accounts. Checks the per-target SCP quota at plan time (default 5, configurable with `max_scps_per_target`). |
| [`permission-boundary`](modules/permission-boundary) | Each target member account | Creates the boundary policy for delegated IAM. |
| [`identity-center`](modules/identity-center) | IAM Identity Center instance | Creates permission sets, policy attachments and assignments. Each permission set requires a boundary unless explicitly exempted. |

## What the guardrails enforce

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
| `security-services` | Deny stopping or changing CloudTrail trails, CloudTrail Lake event data stores, Insights, and AWS Config recording, delivery channels, aggregators and retention, and deleting Config rules and conformance packs | Yes |
| | Deny disabling or muting GuardDuty (suppression filters, archiving findings, trusted IP and entity lists, threat-intel sets, publishing destinations, malware protection plans, member monitoring, protection features and the organization configuration), Security Hub (members, single controls, automation rules, updating findings, cross-Region aggregators, product finding imports, the organization configuration and configuration policies) and Access Analyzer (archive rules, updating findings and analyzers) | Yes |
| `data-and-compute` | Deny disabling EBS encryption by default or changing its default KMS key | Yes |
| | Deny changing the account-level S3 Block Public Access | Yes |
| | Deny launching instances without IMDSv2 | No |
| | Deny launching instances with an IMDS hop limit other than 1, so bridge-networked containers cannot fetch the instance role's credentials (optional, off by default; Auto Scaling and EKS managed node group launches are not covered) | Yes |
| | Deny changing instance metadata options on running instances unless the change keeps IMDSv2 required (and, with the hop-limit option, keeps the hop limit at 1) | Yes |
| | Deny RAM resource shares that allow principals outside the organization, and adding to existing ones | Yes |
| `region-restriction` | Deny regional services outside `allowed_regions` (global services carved out; optional) | Yes |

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

## Usage

```hcl
module "scp_baseline" {
  source = "github.com/DustyStudy/aws-org-guardrails//modules/scp-baseline?ref=v0.7.0"

  target_ids = ["ou-ab12-cdefgh34"]
  exempt_principal_arns = [
    "arn:aws:iam::*:role/security-breakglass",
    "arn:aws:iam::*:role/security-pipeline",
  ]
  allowed_regions = ["us-east-1", "us-west-2"]
}
```

Full examples:

- [`examples/commercial`](examples/commercial): SCPs, the boundary in a member account, and bounded Identity Center permission sets.
- [`examples/govcloud`](examples/govcloud): the same guardrails in `aws-us-gov`.

**Roll out carefully.** An SCP applies to every principal in the target at
once. Attach bundles to a sandbox OU first, confirm the exempt roles exist in
every account, and only then move up to production OUs. SCPs never apply to
the management account, so keep workloads out of it.

## Testing

```sh
# The fast checks CI and the Claude Code Stop hook run, quiet on success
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
[`guardrails_tools/iam_eval.py`](guardrails_tools/iam_eval.py). It supports
only the IAM features these policies use and raises on anything else, so a
new statement cannot pass a test because the evaluator skipped part of it.
Its own semantics are pinned down in
[`tests/test_iam_eval.py`](tests/test_iam_eval.py).

The required `Terraform fmt, validate and TFLint` and
`Policy behavior and Lambda tests (pytest)` jobs call `check.sh terraform`
and `check.sh python`. TFLint, `terraform test` on two Terraform versions,
Checkov, Trivy, Gitleaks, zizmor and CodeQL stay CI-only. In Claude Code
cloud sessions a Stop hook (`.claude/hooks/on-stop.sh`) runs
`scripts/check.sh` and sends failures back to Claude, giving up after 3
tries. `.claude/settings.json` denies Claude's Edit tool on the hook, the
settings and `scripts/check.sh`; that covers the Edit tool only (a shell
command can still write them), so the required CI jobs are the gate.
`REVIEW.md` holds the rules for Claude Code Review, and
`.github/CODEOWNERS` lists the risky paths.

## What's new in v0.7.0

Several statements deny more than v0.6.0 did. Read the
[upgrade notes](CHANGELOG.md#070---2026-12-23) before attaching.

- **`bedrock-mantle` covered:** the opt-in that keeps IAM users out of
  Bedrock now reaches this second endpoint, and the model allow-list can too
  (`allowed_bedrock_mantle_model_patterns`, off by default).
- **Security review fixes:** changes to existing SAML and OIDC providers,
  credential reactivation, finding suppression, more AWS Config, GuardDuty
  and Security Hub changes, and default EBS key changes are denied outside
  exempt roles.
- **Bedrock logging and SageMaker:** only `security-*` roles can change
  Bedrock invocation logging by default, notebook lifecycle configurations
  are locked down, and the KMS requirement covers more job types.
- **Live-tested in GovCloud:** Bedrock API keys and the three Lambda modules.

## Status and limits

- **Live-tested in commercial AWS and in GovCloud (US):** the baseline
  SCPs, the permissions boundary, the AI/ML SCPs and the `identity-center`
  module (see [docs/PROOF.md](docs/PROOF.md) for what was and was not
  covered). The detective and remediation modules (`ai-agent-iam-auditor`,
  `bedrock-logging-enforcement`, `sagemaker-notebook-exposure`) are
  live-tested in GovCloud only. `claude-apps-gateway` and
  `bedrock-cost-guardrails` have not been deployed in either partition.
  `bedrock-cost-guardrails` cannot run in GovCloud (no Budgets or Cost
  Explorer there); deploy it in the paired commercial account. Access
  Analyzer and the live probes are not part of CI yet, because they need
  AWS credentials.
- **GovCloud notes:** with both GovCloud regions allowed the
  `region-restriction` bundle never fires; allowing only one region denies
  `us-gov.*` cross-region inference, which also routes to the other region.
  GovCloud allows 10 SCPs per target and 10,240 characters per SCP, the same
  as commercial.
- SCPs do not restrict service-linked roles or the management account.
- The permissions boundary closes IAM escalation paths only. A bounded
  principal can still act as a more privileged role through a service that
  already runs as it: `lambda:UpdateFunctionCode` on an existing function
  whose execution role is an admin role, `ssm:SendCommand` or
  `ssm:StartSession` on an instance whose profile is an admin role, and
  `codebuild:StartBuild` with `buildspecOverride` on a project whose
  service role is an admin role. None of these needs `iam:PassRole`. Keep
  compute that runs as a privileged role in accounts or under tags that
  bounded principals cannot reach, or deny those actions on it in their
  identity policies.
- `ProtectAuditLogging` protects the trail and recorder settings, not where
  they deliver. The organization trail's S3 bucket and KMS key in the
  log-archive account are not covered by these SCPs: protect them with the
  bucket policy, the key policy, Object Lock and by keeping log-archive
  administration to the security pipeline.
- The permissions boundary does not limit `sts:AssumeRole`. A bounded
  principal can assume a same-account role that is not bounded if that
  role's trust policy allows the account (CDK bootstrap roles do, for
  example). Scope such trust policies to named principals.
- The evaluator models one policy layer. It does not model the SCP
  inheritance chain, resource policies or session policies.
- Resource control policies (RCPs) and declarative policies are not covered
  yet. See [docs/DESIGN.md](docs/DESIGN.md) for the roadmap and the reasoning
  behind each design choice, and [docs/CONTROLS.md](docs/CONTROLS.md) for the
  NIST SP 800-53 Rev5 mapping.

## Latest test results

v0.7.0, verified on 2026-12-23 from a clean worktree of the release branch,
Windows 11, Terraform 1.16.6. The release evidence is in
[RELEASE_CHECKLIST.md](RELEASE_CHECKLIST.md).

| Check | Result |
|---|---|
| `terraform fmt`, `terraform validate` (14 roots plus the three GovCloud proof stacks) | pass |
| `terraform test` (mocked providers), every module with an `aws-us-gov` case; CI runs 1.9.8 and 1.16.4 | 153 of 153 |
| `ruff check`, `ruff format --check` | pass |
| `pytest` (boto3 mocked) | 632 passed |
| Checkov, Trivy, Gitleaks, zizmor, CodeQL, TFLint (AWS ruleset on every module) | run in CI on the pull request |
| IAM Access Analyzer `ValidatePolicy`, default and all-options renders plus the standalone AI/ML SCPs | 0 blocking findings in `aws` and in `aws-us-gov` (2026-12-23) |
| Live probes in a GovCloud organization: baseline SCPs, region bundle, boundary, five of the seven AI/ML SCPs, Identity Center | 61 of 61 probes and 6 of 6 read-backs matched ([run 4](docs/PROOF.md#run-4-2026-12-07-govcloud)); stack destroyed afterwards |
| Live run in GovCloud on 2026-12-23: Bedrock API keys, the AI/ML and baseline SCPs, Identity Center, the three Lambda modules | 69 of 69 probes, 6 of 6 read-backs and 19 of 19 module checks matched ([run 5](docs/PROOF.md#run-5-2026-12-23-bedrock-api-keys-and-the-lambda-modules-in-govcloud)); stacks destroyed afterwards |
| Added since run 4 with offline tests only | the `bedrock-mantle` model allow-list, and every statement [PROOF.md](docs/PROOF.md#not-covered-by-these-runs) does not name |

Access Analyzer ran read-only and created nothing. The live probes ran
against a proof stack attached to one GovCloud member account.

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
| [`ai-ml-guardrails`](modules/ai-ml-guardrails) | Preventive | SCPs protecting Bedrock logging and Guardrails, an optional model allow-list, an optional deny of Bedrock to IAM users (LLMjacking), an optional deny of SageMaker default buckets owned outside the org (bucket sniping), an optional deny of Bedrock global cross-Region inference, and SageMaker notebook lockdown |
| [`bedrock-logging-enforcement`](modules/bedrock-logging-enforcement) | Auto-remediation | Re-enables Bedrock invocation logging if it's disabled |
| [`ai-agent-iam-auditor`](modules/ai-agent-iam-auditor) | Detective | Flags over-permissioned IAM roles trusted by AI services (including Bedrock AgentCore) or behind Bedrock Agent action groups |
| [`bedrock-cost-guardrails`](modules/bedrock-cost-guardrails) | Detective | Budget ceiling and anomaly detection on Bedrock spend |
| [`sagemaker-notebook-exposure`](modules/sagemaker-notebook-exposure) | Auto-remediation (partial) | Stops SageMaker notebooks with internet or root access enabled and disables root access; a notebook with direct internet access is kept stopped and flagged for recreation, since that setting cannot be changed in place |
| [`claude-apps-gateway`](modules/claude-apps-gateway) | Reference | Deployment reference for the Claude apps gateway on AWS |

Each module's README covers its inputs and deployment. The standalone SCP
JSON in [`policies/ai-ml-guardrails/`](policies/ai-ml-guardrails) works
without Terraform. What is and isn't verified: [docs/PROOF-AI-ML.md](docs/PROOF-AI-ML.md).

## License

[MIT](LICENSE)
