# AWS Org Guardrails

**Set the rule once. Every member account beneath it has to follow it.**

One admin in one account can stop CloudTrail, and a service control policy with one wrong condition key won't stop them or tell you. AWS Org Guardrails is a set of Terraform modules for service control policies (SCPs), a permissions boundary for delegated IAM, and Identity Center permission sets that carry it. The policies are tested as behavior before anything is attached. It is for teams that run AWS Organizations, in commercial AWS or GovCloud (US).

[Quick start](#quick-start) · [How it works](#how-it-works) · [Results](#proven) · [Docs](#documentation)

[![Release](https://img.shields.io/github/v/release/DustyStudy/aws-org-guardrails)](https://github.com/DustyStudy/aws-org-guardrails/releases/latest)
[![CI](https://github.com/DustyStudy/aws-org-guardrails/actions/workflows/ci.yml/badge.svg)](https://github.com/DustyStudy/aws-org-guardrails/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/DustyStudy/aws-org-guardrails/badge)](https://scorecard.dev/viewer/?uri=github.com/DustyStudy/aws-org-guardrails)

See the policies tested, attached and probed live in two minutes:

https://github.com/user-attachments/assets/aeb76328-f0c5-4f0f-a2ae-8d55f78b4332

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

## Quick start

### 1. Ask the policies a question, offline

This renders the real SCPs and checks six API calls against them. You need Terraform 1.9+ and Python 3.12. No AWS account, credentials or Python packages.

```sh
git clone https://github.com/DustyStudy/aws-org-guardrails
cd aws-org-guardrails
python3 - <<'EOF'
from guardrails_tools.iam_eval import Request, scp_decision
from guardrails_tools.render import render

scps = render().scps.values()  # the exact JSON Terraform would deploy
for role in ("workload/app", "security-pipeline"):
    for action in ("cloudtrail:StopLogging", "guardduty:DeleteDetector", "s3:ListAllMyBuckets"):
        context = {
            "aws:PrincipalArn": f"arn:aws:iam::111122223333:role/{role}",
            "aws:RequestedRegion": "us-east-1",
        }
        print(f"{role:20}{action:28}{scp_decision(scps, Request(action, '*', context))}")
EOF
```

```text
workload/app        cloudtrail:StopLogging      explicit_deny
workload/app        guardduty:DeleteDetector    explicit_deny
workload/app        s3:ListAllMyBuckets         allow
security-pipeline   cloudtrail:StopLogging      allow
security-pipeline   guardduty:DeleteDetector    allow
security-pipeline   s3:ListAllMyBuckets         allow
```

The workload role can't touch the audit trail. The security pipeline still can, so it can make repairs.

<a name="usage"></a>

### 2. Attach them to a sandbox OU

> [!WARNING]
> **Test in a sandbox OU first.** An SCP hits every principal in the target at once and can lock teams out. Create the exempt roles in every account before you attach, because afterwards nobody inside the account can. The defaults deny new IAM users and access keys, regional services outside `allowed_regions`, and any EC2 launch that doesn't ask for IMDSv2.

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

Run it from the management account or a delegated policy administrator, and read the plan before you apply. The full stacks, with the boundary and Identity Center, are in [`examples/commercial`](examples/commercial) and [`examples/govcloud`](examples/govcloud).

## What you get

- **Audit logs and detection stay on.** Workloads can't stop CloudTrail or AWS Config recording, or disable GuardDuty, Security Hub or Access Analyzer.
- **Fewer credentials to steal.** New IAM users, access keys and console passwords are denied, and so is everything the member account root user tries.
- **Safer defaults that hold.** IMDSv2, default EBS encryption and account-level S3 Block Public Access can't be switched off by workloads, and resource shares stay inside the organization.
- **App teams create their own roles, safely.** Every role must carry the same permissions boundary, and nobody under it can take it off.
- **AI guardrails too.** Protect Bedrock logging and Guardrails, allow only the models you approve (opt-in), and lock down SageMaker notebooks.
- **You can still fix things.** Most statements exempt a short list of roles you name, and no one else in a member account can create or change a role with those names.
- **The same code in GovCloud.** ARNs follow the partition, and every module has a GovCloud test case.

See [the statements, exemptions and modules](docs/GUARDRAILS.md). Optional denies for backup deletion, SES abuse, Bedrock API keys and more are [inputs](modules/policies/README.md#inputs), off by default.

<a name="modules"></a>

| Module | What it does |
|---|---|
| [`scp-baseline`](modules/scp-baseline) | Attaches the four SCP bundles to roots, OUs or accounts |
| [`permission-boundary`](modules/permission-boundary) | Creates the boundary policy in a member account |
| [`identity-center`](modules/identity-center) | Permission sets that must carry a boundary, plus assignments |
| [`ai-ml-guardrails`](modules/ai-ml-guardrails) | SCPs for Bedrock and SageMaker |
| [`policies`](modules/policies) | Renders the baseline JSON offline, with no AWS provider |

<a name="ai-and-ml-guardrails"></a>

Four more modules [find or repair risky AI settings, or alert on Bedrock spend](docs/GUARDRAILS.md#ai-and-ml-guardrails), and one is a reference deployment of the Claude apps gateway.

## How it works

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

Terraform renders the policies. The tests evaluate that exact JSON against requests such as "a workload role calls `cloudtrail:StopLogging`" and assert the outcome. A broken condition key or a hard-coded partition fails CI before anything is attached.

<a name="latest-test-results"></a>

## Proven

Live runs used the author's own AWS organizations. Early attempts exposed defects that static checks had missed. Those are fixed and written up.

| Check | Result |
|---|---|
| Live probes, commercial AWS, two runs | [62 of 62 matched](docs/PROOF.md) |
| Live probes, GovCloud, 2026-12-23 | [69 of 69 matched](docs/PROOF.md#run-5-2026-12-23-bedrock-api-keys-and-the-lambda-modules-in-govcloud) |
| Detection and repair modules, live in GovCloud | [19 of 19 checks passed](docs/PROOF.md#detective-and-remediation-modules-19-of-19-checks-passed) |
| Offline tests, v0.7.0 | [632 Python tests and 153 `terraform test` runs passed](docs/TESTING.md#latest-test-results) |
| IAM Access Analyzer, both partitions | [0 blocking findings](docs/TESTING.md#latest-test-results) |

Not every statement or module has been probed live. [What the runs did not cover](docs/PROOF.md#not-covered-by-these-runs).

<a name="status-and-limits"></a>

## Good to know

- **SCPs never apply to the management account** or to service-linked roles. Keep workloads out of the management account.
- **The boundary closes IAM escalation paths only.** It does not limit `sts:AssumeRole`, or services that already run as a privileged role, such as an existing Lambda function.
- **Your log bucket needs its own protection.** The SCPs guard the trail's settings, not the S3 bucket and KMS key it delivers to.
- **These settings support compliance; they don't grant it.** No guardrail satisfies a NIST SP 800-53 control on its own.
- **Never deployed:** `claude-apps-gateway` and `bedrock-cost-guardrails`. The second can't run in GovCloud.
- **SCP slots:** four bundles plus `FullAWSAccess` fill 5 per target, the default limit the plan enforces (AWS allows 10). Resource control policies are not covered yet.

[Full list of limits](docs/LIMITS.md).

## Documentation

- [What the guardrails enforce](docs/GUARDRAILS.md) and [NIST SP 800-53 Rev5 mapping](docs/CONTROLS.md)
- [Design decisions and roadmap](docs/DESIGN.md)
- [Rolling out and owning the guardrails](docs/ROLLOUT.md), with a live canary and an expiring exception
- [Live proof](docs/PROOF.md) and [AI/ML proof](docs/PROOF-AI-ML.md)
- [Testing](docs/TESTING.md) and [limits](docs/LIMITS.md)
- What's new: v0.7.0 denies more than v0.6.0 did. Read the [upgrade notes](CHANGELOG.md#070---2026-12-23) first.

Contributing: open an issue or pull request, and run [the checks](docs/TESTING.md#run-the-checks) first. Security: [report privately](SECURITY.md). License: [MIT](LICENSE).
