# Status and limits

What has been tested live, what the guardrails do not cover, and what to know
before you attach them.

- **Live-tested in commercial AWS and in GovCloud (US):** the baseline
  SCPs, the permissions boundary, the AI/ML SCPs and the `identity-center`
  module (see [PROOF.md](PROOF.md) for what was and was not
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
  yet. See [DESIGN.md](DESIGN.md) for the roadmap and the reasoning
  behind each design choice, and [CONTROLS.md](CONTROLS.md) for the
  NIST SP 800-53 Rev5 mapping.
