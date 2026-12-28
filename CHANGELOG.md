# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project
uses [Semantic Versioning](https://semver.org/).

## [Unreleased]

### Security

- `core` bundle: optional `DenyInstanceCredentialsOutsideVpc` statement
  (`deny_instance_credentials_outside_vpc`, off by default) denies every
  action to EC2 instance role credentials unless the call goes through a VPC
  endpoint in the instance's own VPC or comes from a range in
  `instance_credential_egress_cidrs` (empty by default). Exempt roles and
  calls AWS services make for the instance are skipped. Threat: [AWS
  Security Blog, 2026-12-19](https://aws.amazon.com/blogs/security/how-to-detect-and-defend-against-artex-ai-agent-activity-in-your-aws-environment/):
  instance credentials taken from the metadata service were the way in for
  about a third of the ARTEX events AWS describes, and were then used from
  the attacker's own infrastructure. **Check before enabling:** instances
  that reach AWS from an unlisted public address, or through VPC endpoints
  in another VPC, lose all access; see the
  [`policies` inputs](modules/policies/README.md#inputs). Not live-probed
  yet.

## [0.7.0] - 2026-12-23

Minor, not patch: new module inputs, and several statements now deny calls
that earlier releases allowed. Read the upgrade notes before attaching.
Contains the fixes from the 2026-12-13 security review and from the
2026-12-23 GovCloud live test
([docs/PROOF.md](docs/PROOF.md#run-5-2026-12-23-bedrock-api-keys-and-the-lambda-modules-in-govcloud)).

### Upgrade notes

- `ai-ml-guardrails`: the model allow-list does not reach the
  `bedrock-mantle` endpoint unless you set the new
  `allowed_bedrock_mantle_model_patterns`. The default, `null`, renders the
  same policy as before. List the model IDs your teams use there first;
  they can differ from the `bedrock-runtime` IDs. The standalone
  `restrict-bedrock-foundation-models.json` now includes the statement: fill
  in its placeholders or remove it, or every model on that endpoint is
  denied.
- `ai-ml-guardrails`: `bedrock_logging_admin_role_arns` now defaults to
  `["arn:*:iam::*:role/security-*"]`, so `PutModelInvocationLoggingConfiguration`
  is denied to every other role once the policy is attached. Name the role
  that sets logging up under `security-`, or set the list to `[]` to keep
  the old behavior (no Put deny). Every listed role name must start with
  one of the new `protected_role_name_prefixes` (default `["security-"]`);
  lists that name other roles now fail validation. The module now needs
  Terraform 1.9 or later.
- `ai-ml-guardrails`: `lockdown-sagemaker-notebooks` denies creating or
  updating notebook instance lifecycle configurations outside
  `sagemaker_lifecycle_config_admin_role_arns` (default `security-*`).
  `require-sagemaker-encryption` now also covers hyperparameter tuning,
  processing, transform and Autopilot (V1 and V2) jobs; its two job
  statements are renamed `DenySageMakerJobWithoutVolumeKMS` and
  `DenySageMakerJobWithoutOutputKMS` and accept either the older key or the
  `...Arn` key. Jobs on instance types with local NVMe storage, which take
  no volume KMS key, are denied (as training jobs already were). Only
  training jobs have been probed live.
- `bedrock-logging-enforcement`: the Lambda role is renamed
  `security-<name_prefix>-logging-role` (was
  `<name_prefix>-bedrock-logging-role`), so the apply replaces it. Under
  `scp-baseline`'s core bundle only an exempt principal can create a
  `security-*` role or pass it to Lambda, so deploy the module from the
  security pipeline. A new `<name_prefix>-access-logs-<account>` bucket
  receives the invocation-log bucket's server access logs.
- `scp-baseline` core: `DenyIdentityProviderChanges` denies changing or
  deleting existing SAML and OIDC providers outside exempt roles. EKS
  cluster OIDC providers (`oidc-provider/oidc.eks.*`) are left out so
  cluster teardown keeps working; delete other providers from an exempt
  role. With `deny_iam_user_credentials`, `iam:UpdateAccessKey`,
  `iam:UpdateSSHPublicKey` and `iam:UpdateSigningCertificate` are denied
  too, so deactivate a leaked credential from an exempt role (or delete
  it).
- `scp-baseline` security-services: `ProtectThreatDetection` now denies
  `guardduty:ArchiveFindings`, `securityhub:BatchUpdateFindings` and
  `access-analyzer:UpdateFindings`. Analysts who triage or suppress
  findings must do it from an exempt role. With `deny_backup_destruction`,
  `ec2:LockSnapshot` moves to the backup roles, because it can shorten a
  governance-mode lock.

### Fixed

- `ai-ml-guardrails` `DenyBedrockToIamUsers` (opt-in): also denies
  `bedrock-mantle:*`. The `bedrock-mantle` endpoint has its own IAM prefix,
  so an IAM user's Bedrock API key or access key still worked there.
- `ai-ml-guardrails` `restrict-bedrock-foundation-models` (opt-in): a model
  off the allow-list could still be called on the `bedrock-mantle` endpoint.
  `allowed_bedrock_mantle_model_patterns` adds a deny there. Tested offline
  only.
- `proof/probe.py`: the S3 account public access block probe turned the
  block off when no SCP denied it. It now writes the current setting back.
- Docs: `deny_iam_user_credentials` (on by default) also denies allowing
  password recovery for a member account's root user. Found live.
- `RELEASE_CHECKLIST.md` named a real account ID; replaced with a
  placeholder.
- `core/DenyIamUserCredentials` (opt-in): also denies uploading SSH public
  keys and signing certificates, and changing the status of access keys,
  SSH keys and signing certificates (reactivation).
- `security-services/ProtectAuditLogging`: also denies
  `config:DisassociateResourceTypes`,
  `config:DeleteServiceLinkedConfigurationRecorder`,
  `config:PutRetentionConfiguration`, `config:DeleteRetentionConfiguration`,
  `config:DeleteConfigRule` and `config:DeleteConformancePack`.
- `security-services/ProtectThreatDetection`: also denies archiving or
  updating findings directly (`guardduty:ArchiveFindings`,
  `securityhub:BatchUpdateFindings`, `access-analyzer:UpdateFindings`),
  `guardduty:UpdatePublishingDestination`, malware protection plan
  changes, both services' `UpdateOrganizationConfiguration`, Security Hub
  configuration policy changes and disassociation, the legacy
  `securityhub:UpdateFindings`, Security Hub cross-Region aggregator
  changes, `guardduty:UpdateMalwareScanSettings` and
  `access-analyzer:UpdateAnalyzer`. Config rules and conformance packs are
  protected from deletion only: `PutConfigRule` stays open so teams can
  deploy their own rules.
- `security-services/DenyBackupDestruction` (opt-in): also denies
  `backup:UpdateBackupPlan`, `backup:PutBackupVaultNotifications`,
  `backup:DeleteBackupVaultNotifications` and `ec2:LockSnapshot`.
- `data-and-compute/ProtectEbsDefaultEncryption`: also denies
  `ec2:ModifyEbsDefaultKmsKeyId` and `ec2:ResetEbsDefaultKmsKeyId`.
- Permissions boundary: attaching or putting role and user policies, and
  `iam:CreatePolicyVersion`, are now allowed on the delegated path only
  instead of in the broad Allow. The Deny statements already limited them to
  that path, so nothing else changes. Clears a check IAM Access Analyzer
  added after v0.6.0 (`IAM_PERMISSIONS_MANAGEMENT_WITH_STAR_IN_RESOURCE`).
- Permissions boundary: `DenyRoleChangesOutsideDelegatedPath` also denies
  `iam:UpdateRole`, `iam:TagRole` and `iam:UntagRole`.
- Docs overstated the boundary: it closes IAM escalation paths only.
  README, DESIGN and CONTROLS now name the paths it leaves open
  (`lambda:UpdateFunctionCode`, `ssm:SendCommand`/`StartSession`,
  `codebuild:StartBuild` with `buildspecOverride`) and that the trail's S3
  bucket and KMS key in log-archive are not covered.
- `ai-agent-iam-auditor` README: documents that the audit is a heuristic
  and what it misses.

### Added

- `scp-baseline` core: `DenyIdentityProviderChanges`.
- `proof/modules`: live-proof stack and probe for the detective and
  remediation modules. `proof/run2/probe.py` also probes Bedrock API keys,
  `InvokeAgent`, batch inference and logging changes. `proof/govcloud` now
  attaches every SCP it tests, in two phases. Results: `docs/PROOF.md`, run 5.
- `ai-ml-guardrails`: `protected_role_name_prefixes` and
  `sagemaker_lifecycle_config_admin_role_arns` inputs.
- `bedrock-logging-enforcement`: server access logging for the
  invocation-log bucket.
- OpenSSF Scorecard workflow (weekly and on push to main) and README badge
  (#70).
- `scripts/check.sh` runs the fast checks that define done (`terraform fmt`,
  init and validate of every module, example and the render fixture, ruff,
  pytest and the policy JSON), quiet on success. The required
  `Terraform fmt, validate and TFLint` and
  `Policy behavior and Lambda tests (pytest)` jobs now call
  `check.sh terraform` and `check.sh python`; TFLint, `terraform test` and
  the scanners stay CI-only.
- A Claude Code Stop hook (`.claude/hooks/on-stop.sh`) runs
  `scripts/check.sh` in cloud sessions and sends failures back to Claude,
  giving up after 3 tries. `.claude/settings.json` denies Claude's Edit
  tool on the hook, the settings and `scripts/check.sh`; that covers the
  Edit tool only, and the required CI jobs are the gate.
- `REVIEW.md` for Claude Code Review, and `.github/CODEOWNERS` listing the
  SCP and policy modules, the Lambda code, the renderer and tests, `proof/`,
  `scripts/validate_policies.py`, the workflows, `.claude/`,
  `scripts/check.sh` and the dependency manifests.

### Changed

- SECURITY.md links the private advisory form (#71).

## [0.6.0] - 2026-12-07

Minor, not patch: new module inputs, and stricter validation that rejects
values earlier releases accepted (see the upgrade notes).

GovCloud live test (2026-12-07): deployed in a GovCloud (US) organization
and probed: 61 of 61 probes and 6 of 6 read-backs matched ([docs/PROOF.md](docs/PROOF.md#run-4-2026-12-07-govcloud)).
IAM Access Analyzer: 0 blocking findings in `aws-us-gov`.

### Upgrade notes

- `bedrock-logging-enforcement`: the log bucket keeps its name
  `<name_prefix>-bedrock-invocation-logs-<account>` whenever that fits in 63
  characters, so existing buckets are not replaced. Only a longer one, such
  as the default prefix's 64 characters (which failed to apply), becomes
  `<name_prefix>-inv-logs-<account>` (a distinct suffix, so two prefixes
  cannot resolve to the same bucket). `name_prefix` is limited to 34
  characters.
- `bedrock-cost-guardrails` now fails at plan time in `aws-us-gov`. Deploy
  it in the paired commercial account.
- `reserved_concurrent_executions` in the Lambda modules: `null` means no
  reservation, and 0 is rejected.

### Fixed

- `permission-boundary` could not be planned in `aws-us-gov` or `aws-cn`:
  the policies module checked its commercial default `allowed_regions`
  against the partition. Found by the GovCloud proof stack's first plan.
- `bedrock-logging-enforcement`: log bucket name over the 63-character S3
  limit with the default prefix, in every partition.
- `bedrock-cost-guardrails` and the Lambda module READMEs claimed they work
  the same in GovCloud; Budgets and Cost Explorer have no GovCloud endpoint,
  and the Lambda modules have not been deployed there.

### Added

- `proof/govcloud`: GovCloud live-proof stack. `proof/probe.py` and
  `proof/run2/probe.py` take the region, protected role names and principal
  mapping as options, and report errors that never reached a policy check
  as not evaluated rather than not denied.
- `ai-agent-iam-auditor`, `bedrock-logging-enforcement`,
  `sagemaker-notebook-exposure`: `AWS_USE_FIPS_ENDPOINT=true` in `aws-us-gov`;
  `reserved_concurrent_executions` input.
- `claude-apps-gateway`: FIPS TLS policy on the load balancer in
  `aws-us-gov`, the GovCloud RDS CA bundle in the Dockerfile notes; `iam_role_path` and
  `permissions_boundary_arn` inputs; a GovCloud section in its README.
- An `aws-us-gov` case in every module's `terraform test` suite, and AI/ML
  SCP evaluation with GovCloud ARNs (`tests/test_ai_ml_govcloud.py`).
- `examples/govcloud` now includes Identity Center permission sets with the
  boundary.

### Changed

- Docs: GovCloud allows 10 SCPs per target and 10,240 characters per SCP
  (read from Service Quotas). With both GovCloud regions allowed the
  region bundle never fires; allowing one region denies `us-gov.*`
  cross-region inference.

## [0.5.0] - 2026-12-01

### Upgrade notes

These changes can make an existing configuration fail to plan or change
what a policy denies. Details are in `RELEASE_CHECKLIST.md`.

- **Permissions boundary:** a bounded principal can no longer attach,
  detach, put or delete policies on, or update the trust policy of, a role
  or user that does not carry this boundary, including one under the
  delegated path (for example a role an unbounded pipeline created there).
  Put the boundary on such principals or move them off the delegated path.
  Bounded principals also lose the IAM password policy, account alias and
  STS global-endpoint token settings.
- **`ProtectThreatDetection`** also denies
  `securityhub:DisableImportFindingsForProduct`,
  `guardduty:DeleteThreatIntelSet`, `UpdateThreatIntelSet` and
  `UpdateMemberDetectors` to non-exempt roles.
- **`ai-ml-guardrails`:** an exemption ARN must be an exact role or user
  name, or a pattern whose name starts with at least 3 non-wildcard
  characters (`role/*-*` and `role/se*` now fail the plan; `role/ci` passes).
- **`policies`:** `cn-*` regions need `partition = "aws-cn"`, and `aws-cn`
  accepts only `cn-*` regions, even with region restriction off (the default
  `allowed_regions` are commercial, so `aws-cn` callers must set them).
- **`scp-baseline`:** new `max_scp_characters` (default 10240) fails the
  plan when a bundle is larger. Set 5120 where the old limit still applies.
- **Lambda modules** (`ai-agent-iam-auditor`, `bedrock-logging-enforcement`,
  both `sagemaker-notebook-exposure` variants): each adds two CloudWatch
  alarms, on Lambda `Errors` and on its dead-letter queue (about USD 0.20 a
  month together), an SNS topic policy that lets those alarms publish, and
  a KMS key-policy statement for
  `cloudwatch.amazonaws.com`. The topic policy replaces the default one:
  same-account principals now need an IAM grant to publish or subscribe.
- `bedrock-logging-enforcement` and the SageMaker remediation Lambda now
  fail the invocation when remediation or the SNS alert fails, so these
  show up as Lambda errors, retries and DLQ messages instead of a success.

### Security

- Permissions boundary: closed an escalation where a bounded principal
  grants AdministratorAccess to an unbounded role under the delegated path,
  adds itself to its trust policy and assumes it.
- Failed Bedrock logging re-enables and lost SNS alerts no longer look like
  successful runs; Lambda errors and the dead-letter queues are now alarmed.

### Fixed

- `requirements-dev.txt` installs on Windows (`colorama` was missing from
  the hash-locked file); a test catches the next lock that drops it.
- The event-driven SageMaker rule ignores failed `CreateNotebookInstance`
  and `UpdateNotebookInstance` calls.
- `ai-agent-iam-auditor` flags a wildcard resource type (`kms:*` on
  `...:*/*`).
- `guardrails_tools.iam_eval` rejects a statement with both `Action` and
  `NotAction`, or `Resource` and `NotResource`.
- `scripts/validate_policies.py` requires a `us-gov-*` region for
  `--partition aws-us-gov` (and uses the FIPS endpoint there) and a `cn-*`
  region for `aws-cn`, so a render is never validated against another
  partition's endpoint. `guardrails_tools.render` picks `cn-*` regions for
  `aws-cn`.
- `ai-ml-guardrails` README documents how many SCPs it attaches per target.

### Changed

- Dependencies: boto3 1.44.11, ruff 0.17.6, harden-runner 2.23.0,
  codeql-action 4.39.5.

## [0.4.0] - 2026-11-29

### Upgrade notes (release review, 2026-11-30)

These changes can make an existing configuration fail to plan or change
what a policy denies. Details are in `RELEASE_CHECKLIST.md`.

- `ai-agent-iam-auditor`, `bedrock-logging-enforcement`,
  `claude-apps-gateway` and both `sagemaker-notebook-exposure` modules now
  require `hashicorp/aws >= 6.0, < 7.0`. They already used an attribute
  that exists only in 6.x, so they did not work on 5.x.
  `bedrock-cost-guardrails` is capped at `< 7.0`.
- `scp-baseline` fails the plan when `enabled_bundles` is empty or names
  only bundles that do not exist or are turned off. Before, it planned zero
  SCPs without error.
- `ai-ml-guardrails` requires at least one valid `target_ids` entry.
- `delegated_role_path` rejects `*` and `?`; `ses_iam_user_exempt_principal_arns`
  and the `ai-ml-guardrails` exemption lists reject names made only of
  wildcards; `protected_role_name_prefixes` rejects wildcard-only prefixes.
  `ai-ml-guardrails` is capped at `hashicorp/aws < 7.0`.
- `DenyBedrockToIamUsers` and `DenySesToIamUsers` (both opt-in) now also
  match `aws:PrincipalType = FederatedUser`, the sessions an IAM user key
  mints with `sts:GetFederationToken`. That was a way around both. Exempt
  users' federated sessions are denied too.
- `DenyDisallowedFoundationModels` (opt-in model allow-list) denies
  `bedrock:InvokeModel*`, so the bidirectional stream is covered. Batch
  inference (`CreateModelInvocationJob`) is still not covered.
- KMS keys in the workload modules set `deletion_window_in_days = 30`
  explicitly (the AWS default): a one-time in-place diff.
- The Bedrock log bucket and the gateway's ALB log bucket deny requests
  without TLS.
- The four Lambda roles can write only to their own log group and can no
  longer create log groups.
- `ai-agent-iam-auditor`: an SDK error in Bedrock Agents discovery or an
  IAM read is reported as a coverage gap instead of aborting the run before
  the alert; a failed SNS publish now fails the invocation; summaries over
  256 KB are truncated with a note; service-wide wildcards on type-wide
  ARNs (`arn:aws:s3:::*`, `arn:aws:s3:::*/*`, `key/*`, IAM role ARNs for
  `sts:*`) or with `NotResource` are flagged, and
  `sensitive_wildcard_services` is case-insensitive.

### Fixed (release review, 2026-11-30)

- `RequireImdsHopLimitOneOnModify` (opt-in `require_imds_hop_limit_one`)
  used `NumericNotEquals` on the String-typed key
  `ec2:Attribute/HttpPutResponseHopLimit`, which Access Analyzer reports as
  `TYPE_MISMATCH`; it now uses `StringNotEquals`, so raising the hop limit
  on a running instance is denied as documented.

- CI: `tflint --recursive` now loads the repo-root `.tflint.hcl`, so the
  AWS ruleset applies to every module (it applied to none before).
- `scripts/validate_policies.py` also validates a render with every
  opt-in statement on; before, Access Analyzer never saw them.
- `requirements-validate.txt` is hash-locked (`pip install
  --require-hashes`).
- `guardrails_tools.iam_eval`: ARN condition operators match each ARN
  component separately, as IAM does, and a malformed ARN pattern always
  raises.
- `examples/commercial` and `examples/govcloud` build ARNs from the partition.
- Two tests that could not fail now can (SageMaker pending-tag gate,
  auditor managed-policy evaluation), and the six workload modules have
  `terraform test` suites.

### Security

- Opt-in `security-services/DenySessionManagerPreferencesChanges`
  (`deny_session_manager_preferences_changes`, off by default) denies
  `ssm:CreateDocument`, `UpdateDocument`, `UpdateDocumentDefaultVersion`,
  `DeleteDocument` and `ModifyDocumentPermission` on the Session Manager
  preferences document `SSM-SessionManagerRunShell` in every Region, except
  to exempt roles and `session_manager_preferences_exempt_principal_arns`.
  Threat: [AWS bulletin
  2026-203-AWS](https://aws.amazon.com/security/security-bulletins/2026-203-aws/)
  (CVE-2026-134070): revisions of the runbook
  `AWSConfigRemediation-EnableSystemsManagerSessionManagerAuditLogsToS3`
  created before 2026-10-22 let a user who may run it inject settings
  (shell profile, run-as user, timeouts, logging destinations) into the
  preferences document of a Region where it does not exist yet. This is
  defense in depth, not the fix: move to the latest runbook revision, review
  the document in every Region and keep a trusted one there. **Check before
  enabling:** the Session Manager preferences console page, that runbook
  and any other automation that writes the document must run as a listed
  role, and a listed role must not be one untrusted users can run an
  earlier runbook revision as. Not covered: session documents under other
  names, and tags on the preferences document. Adds about 400 characters to `security-services`.

- Opt-in `security-services/DenyBackupDestruction` (`deny_backup_destruction`,
  off by default) denies deleting AWS Backup recovery points, vaults, plans
  and selections, `UpdateRecoveryPointLifecycle`,
  `DisassociateRecoveryPoint`, vault access-policy changes, removing Vault
  Lock, `UpdateRegionSettings` and `ec2:UnlockSnapshot`, except to exempt
  roles and `backup_destruction_exempt_principal_arns`. Threat: ransomware
  operators destroy backups first; [Amazon Threat Intelligence,
  2026-02-20](https://aws.amazon.com/blogs/security/ai-augmented-threat-actor-accesses-fortigate-devices-at-scale/)
  describes the FortiGate campaign actor targeting Veeam backup servers as
  a ransomware precursor (on-prem, not AWS Backup). Direct
  `ec2:DeleteSnapshot` and `rds:Delete*Snapshot` are not denied, because AWS
  Backup expires those recovery points through the customer's backup
  service role; pair with Vault Lock. Adds about 650 characters to
  `security-services` (estimated about 2,700 with every option on).

- `core/DenyProtectedRoleChanges` now denies `iam:PassRole` on protected
  roles to non-exempt principals. Compute running as an exempt role
  inherits its exemption, so passing one was a way around every
  guardrail. **Check before upgrading:** non-exempt automation that passes
  a `security-*` role (for example a stack that deploys a Config or
  GuardDuty helper) must run as an exempt role.
- `security-services/ProtectAuditLogging` now denies
  `config:PutDeliveryChannel` (redirecting Config history to another
  bucket) and `config:PutConfigurationAggregator`.
- `security-services/ProtectThreatDetection` now also denies the ways to
  mute a detector without disabling it: GuardDuty trusted IP and entity
  lists (`CreateIPSet`, `UpdateIPSet`, `CreateTrustedEntitySet`,
  `UpdateTrustedEntitySet`), Security Hub per-control disables
  (`UpdateStandardsControl`, `BatchUpdateStandardsControlAssociations`),
  automation rules (v1 and v2) and `DisableSecurityHubV2`, and Access
  Analyzer archive rules (`CreateArchiveRule`, `UpdateArchiveRule`,
  `ApplyArchiveRule`). In a delegated administrator account, manage
  these from an exempt role.
- Permissions boundary: `DenyRoleChangesOutsideDelegatedPath` and
  `DenyUserChangesOutsideDelegatedPath` now include
  `iam:PutRolePermissionsBoundary` and `iam:PutUserPermissionsBoundary`,
  so a bounded principal cannot swap a stricter boundary on an admin
  principal for this one.
- Permissions boundary: new `DenyIdentityProviderChanges` denies updating,
  deleting or changing the audiences of existing SAML and OIDC providers.
  Admin roles that trust a provider could otherwise be taken over by
  rewriting its metadata. Creating providers is still allowed.

### Added

- `data-and-compute` bundle: optional `DenyEmrLogBucketOutsideOrg`
  statement (`deny_emr_log_bucket_outside_org`, off by default) denies
  object reads and writes, `ListBucket` and `GetBucketLocation` on buckets
  named `aws-logs-<account-id>-<region>` whose `aws:ResourceOrgID` is not
  the caller's organization. The EMR module of AWS SDK for pandas
  (awswrangler) 1.1.0 to before 3.18.0 used that name as the default
  cluster log location without checking the owner, so a look-alike bucket
  created first in another account received the cluster logs, step output
  included. Buckets in standalone accounts have no `aws:ResourceOrgID` and
  are denied too. It adds no SCP. Threat:
  [AWS bulletin 2026-181-AWS, CVE-2026-127119](https://aws.amazon.com/security/security-bulletins/2026-181-aws/).
  NIST SP 800-53 Rev5: AC-3, AC-4, SC-7.

- `data-and-compute` bundle: optional `DenyInstanceDisableApiTerminationChange`,
  `DenyInstanceDisableApiStopChange` and `DenyInstanceProtectionAttributeChange`
  statements (`deny_instance_protection_changes`, off by default). They deny
  `ec2:ModifyInstanceAttribute` on an instance when the request changes
  termination or stop protection, on or off, using `ec2:Attribute/<name>`
  and, for the `Attribute=<name>` request form, `ec2:Attribute`. Exempt
  roles and `instance_protection_exempt_principal_arns` keep it. Limits:
  protection set at launch (`RunInstances`, launch templates) has no
  condition key and is not covered. Confirmed live (docs/PROOF.md run 3):
  both request forms and stop protection are denied, other attribute
  changes are not. About 1,000 characters; adds no
  SCP. Threat: attackers mining with compromised IAM credentials turned on
  termination protection so responders had to switch it off before
  deleting the instances (Amazon, 2025-12-16).

- `core` bundle: optional `DenyVendorOffNetwork<Name>` statements
  (`third_party_vendor_networks`, empty by default). For each listed
  outside vendor, the IAM roles and users its credentials belong to are
  denied access unless the call comes from the source CIDRs the vendor
  publishes, so a credential copied out of the vendor in a breach fails
  from the attacker's network. VPC endpoint calls carry no `aws:SourceIp`
  and are denied too; calls AWS services make for the caller are skipped,
  and exempt roles are unaffected. Limits: `sts:GetCallerIdentity` cannot
  be denied, so a stolen key still confirms who it is; sessions minted on
  the vendor network before the theft (a chained role, a
  `GetFederationToken` user) carry another ARN, so roles the vendor chains
  into must be listed too; it does not stop an attacker running code on
  the vendor's own machines; and it cannot be used for vendors without
  fixed egress ranges. Each vendor adds about 470 characters to the core
  bundle. It adds no SCP. Threat: the 2026
  Fireworks AI breach, where stolen internal credentials exposed API keys
  and tokens customers stored as job environment variables, for resale
  of LLM access ([Fireworks AI, 2026-10-09](https://fireworks.ai/security/bulletins/october-2026-security-incident)).
  NIST SP 800-53 Rev5: AC-3, AC-4, SC-7, SA-9, IA-5.
- `guardrails_tools.iam_eval`: `IpAddress` and `NotIpAddress` condition
  operators, so network conditions are tested as behavior.
- `data-and-compute` bundle: optional `DenyTaggedKmsKeysOffOrgNetwork`
  statement (`deny_tagged_kms_keys_off_org_network`, off by default)
  denies `Sign`, `Decrypt`, `GenerateDataKey*`, `ReEncrypt*`,
  `GenerateMac`, `DeriveSharedSecret`, `CreateGrant`, `PutKeyPolicy`,
  `ReplicateKey`,
  `TagResource` and `UntagResource` on KMS keys tagged
  `guardrails:network-perimeter=true` unless the call arrives through a
  VPC endpoint owned by an account in the caller's organization
  (`aws:VpceOrgID`). Credentials stolen from a developer laptop then
  cannot sign or decrypt with those keys from the attacker's own network.
  Grants and key-policy changes are covered because an outside account
  added that way is not bound by the SCP; tag changes are covered so the
  tag cannot be stripped first. Calls AWS services make for the caller
  (`aws:ViaAWSService`, `aws:PrincipalIsAWSService`) are skipped, and
  exempt roles keep access. Data read through such a service (an SSE-KMS
  S3 object) is not covered and needs that service's own perimeter, and
  replicas created before the deny must be tagged too. It adds no SCP. Threat: the 2026 Binance
  hot-wallet theft, which began with malware on one engineer's work
  laptop ([CoinDesk, 2026-11-03](https://www.coindesk.com/business/2026/11/03/binance-s-usd6-3-billion-hack-began-with-a-fake-job-interview-exchange-says)).
  NIST SP 800-53 Rev5: AC-3, AC-4, SC-7, IA-2.

- `data-and-compute` bundle: optional `DenyAthenaResultsBucketOutsideOrg`
  statement (`deny_athena_results_bucket_outside_org`, off by default)
  denies object reads and writes, `ListBucket` and `GetBucketLocation` on
  buckets named `aws-athena-query-results-<account-id>-<region>` whose
  `aws:ResourceOrgID` is not the caller's organization. AWS SDK for pandas
  (awswrangler) before 3.16.1 used that name as the default Athena result
  location without checking the owner, so a look-alike bucket created
  first in another account could read and change query results. Buckets
  in standalone accounts have no `aws:ResourceOrgID` and are denied too.
  It adds no SCP, so the per-target quota is unchanged. Threat:
  [AWS bulletin 2026-153-AWS, CVE-2026-118029 (2026-10-28)](https://aws.amazon.com/security/security-bulletins/2026-153-aws/).
  NIST SP 800-53 Rev5: AC-3, AC-4, SC-7, SI-7.

- `ai-ml-guardrails`: optional `deny-bedrock-global-cross-region-inference`
  SCP (`enable_deny_bedrock_global_cross_region_inference`, off by
  default) denies Bedrock calls made through global cross-Region inference
  profiles (`global.*`), which route to any commercial Region worldwide.
  It is the SCP from the [Bedrock user guide](https://docs.aws.amazon.com/bedrock/latest/userguide/global-cross-region-inference.html), made partition-agnostic. Geographic
  profiles (`us.*`) keep working. The core `region-restriction` bundle
  already denies global profiles as a side effect; this keeps the data
  boundary explicit for adopters without it. Threat: stolen keys allowed
  `global.*` kept most attacker calls working while a `us.*`-only key was
  throttled ([Wiz, 2026-10-30](https://www.wiz.io/blog/black-october-for-ai-developer-platforms)).
  NIST SP 800-53 Rev5: AC-4, SC-7, SA-9(5), CM-7.

- `ai-ml-guardrails`: optional `DenyReconfigureBedrockInvocationLogging`
  statement in the `deny-disable-bedrock-logging-and-guardrails` SCP
  (`bedrock_logging_admin_role_arns`, empty by default, which adds no
  deny) denies `bedrock:PutModelInvocationLoggingConfiguration` to every
  principal outside the listed roles. The SCP already denied deleting
  invocation logging, but a Put could redirect it to another bucket or
  drop text delivery with the same effect. List the
  `bedrock-logging-enforcement` Lambda role so it can still restore
  logging. NIST SP 800-53 Rev5: AU-9, AU-12.

- `ai-ml-guardrails`: optional `deny-sagemaker-default-bucket-outside-org`
  SCP (`enable_deny_sagemaker_default_bucket_outside_org`, off by default)
  denies object reads and writes, `ListBucket` and `GetBucketLocation` on
  buckets named `sagemaker-<region>-<account-id>` whose
  `aws:ResourceOrgID` is not the caller's organization. A look-alike
  default bucket created first in another account can then neither
  receive nor serve training code. AWS-owned sample buckets do not match
  the name pattern. Threat:
  [AWS bulletin 2026-142-AWS, CVE-2026-112408 (2026-10-21)](https://aws.amazon.com/security/security-bulletins/2026-142-aws/).
  NIST SP 800-53 Rev5: AC-3, AC-4, SC-7, SR-11.

- `data-and-compute` bundle: optional `RequireImdsHopLimitOne` statement
  (`require_imds_hop_limit_one`, off by default) denies `ec2:RunInstances`
  unless `ec2:MetadataHttpPutResponseHopLimit` is 1, outside the exempt
  roles. A bridge-networked container then cannot reach IMDS for the
  instance role's credentials. Launches that leave the hop limit unset are
  denied too. Host-networked containers still reach IMDS, and launches by
  service-linked roles (Auto Scaling, EKS managed node groups) are outside
  SCPs. Threat:
  [StepSecurity, LiteLLM 1.107.0 compromised on PyPI and Docker (2026-10-21)](https://www.stepsecurity.io/blog/litellm-1-107-0-compromised-pypi-backdoored-wheels-credential-stealer):
  the backdoored image queried IMDSv2 for role credentials.
  NIST SP 800-53 Rev5: AC-6, SC-7. The test evaluator gains
  `NumericEquals` and `NumericNotEquals`, which reject policy variables and
  non-numeric values.

- `core` bundle: optional `DenyServiceSpecificCredentials` statement
  (`deny_service_specific_credentials`, off by default) denies
  `iam:CreateServiceSpecificCredential` and
  `iam:ResetServiceSpecificCredential` outside the exempt roles, so a
  stolen identity cannot add a Bedrock API key, CodeCommit Git credential
  or Keyspaces password to an existing IAM user as a second way in.
  Deactivating and deleting these credentials stays open. Threat:
  [FortiGuard Labs, Bedrock LLMjacking (2026-09-03)](https://www.fortinet.com/blog/threat-research/someone-else-is-using-your-ai),
  [StepSecurity, GhostAction returns (2026-10-09)](https://www.stepsecurity.io/blog/ghostaction-returns).
  NIST SP 800-53 Rev5: AC-2, IA-5.

- `ai-agent-iam-auditor`: audits Bedrock AgentCore execution roles (trust
  principal `bedrock-agentcore.amazonaws.com`) and flags
  `sensitive_unscoped_actions` (AgentCore invoke, memory and API-key
  actions and `secretsmanager:GetSecretValue` by default) allowed on `*`
  or on a type-wide resource such as `runtime/*`, `memory/*` or
  `secret:*`. Threat:
  [Zenity Labs, AgentCorruption (2026-10-08)](https://labs.zenity.io/post/agentcorruption-how-a-single-prompt-collapsed-the-entire-cloud-security-model).
  NIST SP 800-53 Rev5: AC-6, AC-6(1), AC-2(7), CA-7.

### Changed

- `ai-agent-iam-auditor`: the audit Lambda can read the account's
  customer-managed policies as well as AWS managed ones, because the
  AgentCore console creates the execution policy as customer-managed.
  Existing deployments can report roles they did not report before.

### Security

- `claude-apps-gateway`: the Dockerfile fails the build when the bundled
  `claude` binary embeds a Bun runtime older than 1.4.4, the first release
  carrying the fixed Brotli decoder (CVE-2026-111497, an out-of-bounds write
  reachable with a crafted Brotli stream). ECR scan-on-push reads OS
  packages only and can't see a runtime compiled into a single binary. A
  binary without a `Bun vX.Y.Z` banner fails the check rather than skipping
  it. Limits: it reads Bun's version banner, so it covers only Bun's copy of
  Brotli, and it checks new builds, not images already pushed; redeploy
  under a new tag to replace a running task. NIST SP 800-53 Rev5: SI-2, RA-5.

- `core/DenyRootUser` no longer denies centralized root access sessions
  (`sts:AssumeRoot`). They carry the root ARN too, so the documented way
  to do root tasks in member accounts was blocked. The deny now applies
  only when `aws:AssumedRoot` is absent.
- `core/DenyProtectedPolicyChanges` (new): denies creating, versioning or
  deleting customer managed policies named with a protected prefix (on any
  IAM path), so a policy attached to a protected role cannot be rewritten
  to change that role. Name such policies with a
  `protected_role_name_prefixes` prefix.
- Permissions boundary: escalation paths closed. Bounded principals can no
  longer attach or put policies on, move (`UpdateUser`), or mint access
  keys, console passwords or service-specific credentials for IAM users
  outside `delegated_role_path`; can no longer create, set or delete
  versions of customer managed policies outside that path; and can no
  longer administer IAM groups at all, since group changes are authorized
  against the group only and a delegated group could take in an unbounded
  user. **Breaking:** bounded principals that manage users or policies
  under other paths, or any groups, lose that access.
- `sagemaker-notebook-exposure`: remediation passed `DirectInternetAccess`
  to `UpdateNotebookInstance`, which has no such parameter, so it always
  failed with a `ParamValidationError` after stopping the notebook. It now
  disables `RootAccess` only and finishes on the next `Stopped` event, so
  `auto_restart` no longer races the update. A notebook with direct
  internet access keeps the pending tag and you are notified to recreate
  it in a VPC. `InService` state changes are now handled, so a notebook
  first seen while `Pending`, or restarted before it is recreated, is
  stopped again.

- `ai-ml-guardrails` / `lockdown-sagemaker-notebooks`: `DirectInternetAccess`
  and `RootAccess` default to Enabled when a create request leaves them
  out, which slipped past the old `StringEquals "Enabled"` checks.
  `CreateNotebookInstance` is now denied unless both are explicitly
  `Disabled`; a new `DenySageMakerRootAccessOnUpdate` keeps the update
  check. **Breaking:** notebook creation must pass both settings.
- `region-restriction`: added `acm`, `billing`, `payments`, `tax`,
  `invoicing`, `freetier`, `notifications`, `notifications-contacts` and
  `ecr-public` to the
  global-service carve-out. Without them, CloudFront certificates, the
  newer billing console permissions, User Notifications and ECR Public
  broke in organizations that do not allow us-east-1.
- `data-and-compute/DenyImdsDowngrade` now allows a metadata options change
  that requests `HttpTokens=required` (`ec2:Attribute/HttpTokens`), so
  instances can be moved to IMDSv2. With `require_imds_hop_limit_one`, the
  new `RequireImdsHopLimitOneOnModify` also requires
  `HttpPutResponseHopLimit=1` on every change. A change that omits either
  value is denied, as before.
- `ai-agent-iam-auditor`: attached and inline policy lists are now
  paginated (IAM can return a partial page), and any read failure,
  including listing roles, is
  reported in a separate "INCOMPLETE" notification and as
  `"complete": false` instead of looking like a clean result.
- `bedrock-logging-enforcement`: drift now covers the S3 key prefix, the
  CloudWatch role and large-data bucket, and any added destination, not
  just the bucket and log group names. An outside destination added
  alongside the managed one was previously reported compliant.

- `security-services`: `ProtectAuditLogging` also denies deleting,
  stopping or changing CloudTrail Lake event data stores, changing
  CloudTrail Insights, and deleting Config aggregators.
  `ProtectThreatDetection` also denies removing or unmonitoring GuardDuty
  and Security Hub members and deleting GuardDuty publishing destinations.
  Exempt roles keep all of it; a delegated administrator that manages
  membership needs its role exempted.
- `scp-baseline`: new `max_scps_per_target` (5 or 10, default 5). AWS
  raised the per-target SCP quota to 10 and the size limit to 10,240
  characters in May 2026. The bundles still keep to the old
  5,120-character limit, and the default stays 5, as a deliberate
  compatibility choice; the docs no longer present 5 and 5,120 as the
  current AWS limits.
- `examples/govcloud`: providers set `use_fips_endpoint = true`.
- Docs: `docs/CONTROLS.md` labels each guardrail as prevent, detect or
  remediate and states the remediation limits; the README no longer says
  `sagemaker-notebook-exposure` fully locks down notebooks.
- `policies` comments: dated threat citations moved out of `scp.tf`; the
  sources stay in this changelog.

## [0.3.0] - 2026-10-06

### Added

- Second live proof (`proof/run2`): the five AI/ML SCPs, the Amazon SES and
  AWS RAM statements and the `identity-center` module, deployed to a real
  organization and probed with real API calls. 27 of 27 SCP probes, 6 of 6
  Identity Center read-backs and 4 of 4 signed-in probes matched; no module
  needed a change ([docs/PROOF.md](docs/PROOF.md)).
- `core` bundle: optional `DenySesToIamUsers` statement
  (`deny_ses_to_iam_users`, off by default) denies every Amazon SES action
  to IAM users, so a leaked access key cannot send mail, verify a sender or
  be used as an SES SMTP password. `ses_iam_user_exempt_principal_arns`
  lists the SMTP users that must keep sending. Roles and Identity Center
  sessions are unaffected. Threat:
  [LevelBlue SpiderLabs, TIKTOUK (2026-10-01)](https://www.levelblue.com/blogs/spiderlabs-blog/tiktouk-tracing-a-wordpress-credential-collection-toolkit).
  NIST SP 800-53 Rev5: AC-2, AC-6, IA-5, SC-5.
- AI and ML guardrails from `aws-ai-guardrails` (v0.2.1), with git history:
  `ai-ml-guardrails`, `ai-agent-iam-auditor`, `bedrock-cost-guardrails`,
  `bedrock-logging-enforcement`, `sagemaker-notebook-exposure` and
  `claude-apps-gateway` under `modules/`, standalone SCP JSON under
  `policies/ai-ml-guardrails/`, Lambda tests under `tests/lambdas/`, and
  `docs/PROOF-AI-ML.md`. Module sources change from
  `aws-ai-guardrails//terraform/<name>` to `aws-org-guardrails//modules/<name>`.
  That repo's own changelog is in this repo's history at
  `_ai/CHANGELOG.md` in commit `4367e71`.
- `data-and-compute` bundle: `DenyExternalResourceShares` blocks creating
  or updating a RAM resource share that allows principals outside the
  organization, and `DenyAssociateToExternalShares` blocks adding
  resources or principals to a share that already allows them. Exempt
  roles can still share externally.
- Live proof: `proof/main.tf` deploys the guardrails to a sandbox OU and
  `proof/probe.py` checks them with real API calls, recording which policy
  type denied each one. First run: 31 of 31 probes matched
  ([docs/PROOF.md](docs/PROOF.md)).

### Changed

- AI/ML modules: the SNS topics in `ai-agent-iam-auditor`,
  `bedrock-logging-enforcement` and both `sagemaker-notebook-exposure`
  variants are encrypted with each module's existing rotating CMK instead
  of the AWS-managed `alias/aws/sns` key.
- `bedrock-logging-enforcement`: the invocation-log bucket uses SSE-KMS
  with the module's CMK. The old comment said Bedrock couldn't deliver to
  SSE-KMS buckets; AWS documents that it can, given a `kms:GenerateDataKey`
  grant to `bedrock.amazonaws.com`, which the key policy now has. Redeploying
  changes the default encryption for new objects only.
- `claude-apps-gateway`: inline Trivy ignores, with reasons, for the
  port-443 egress rule and the SSE-S3 ALB log bucket (ALB access logs
  support only SSE-S3).

## [0.2.1] - 2026-09-29

### Fixed

- Permissions boundary could not be created: IAM's `CreatePolicy` rejects a
  policy variable in the account field of a resource ARN ("The policy failed
  legacy parsing"), which IAM Access Analyzer and the policy simulator both
  accept. Resource and NotResource ARNs now use `*` for the account; the
  `iam:PermissionsBoundary` condition keeps `${aws:PrincipalAccount}`.
- The test evaluator now rejects a policy variable in a resource ARN's
  account field, matching IAM.

## [0.2.0] - 2026-09-29

### Security

- The protected-role statement now also denies `iam:CreateRole`. Before,
  anyone in a member account could create a role named like an exempt
  principal (for example `security-breakglass`) and inherit its exemption.

### Changed

- The `policies` module rejects an exempt role whose name does not start
  with one of `protected_role_name_prefixes`. Callers that exempt a role
  outside those prefixes must add a matching prefix.

## [0.1.1] - 2026-09-29

### Fixed

- Permissions boundary: the broad Allow no longer covers `iam:PassRole` or
  `iam:CreateServiceLinkedRole`. PassRole is granted only for roles under the
  delegated path, and service-linked roles only for the services in the new
  `service_linked_role_services` input. IAM Access Analyzer had reported a
  SECURITY_WARNING for PassRole on `*`; it now reports 0 findings on every
  policy in the commercial and GovCloud partitions.

## [0.1.0] - 2026-09-29

### Added

- `policies` module: four SCP bundles (`core`, `security-services`,
  `data-and-compute`, `region-restriction`) and an account-agnostic
  permissions boundary, rendered without a provider.
- `scp-baseline` module: creates and attaches the bundles, with plan-time
  checks for the 5-SCPs-per-target limit and unknown bundle names.
- `permission-boundary` module: creates the boundary policy in a member account.
- `identity-center` module: permission sets that require a permissions
  boundary unless explicitly exempted, plus group assignments.
- Commercial and GovCloud examples.
- Policy behavior tests on a strict IAM evaluator, `terraform test` suites
  for every module, and an IAM Access Analyzer validation script.
- CI: fmt, validate, TFLint, terraform test on Terraform 1.9 and 1.16,
  ruff, pytest, Checkov, Trivy and Gitleaks.

[Unreleased]: https://github.com/DustyStudy/aws-org-guardrails/compare/v0.7.0...HEAD
[0.7.0]: https://github.com/DustyStudy/aws-org-guardrails/compare/v0.6.0...v0.7.0
[0.6.0]: https://github.com/DustyStudy/aws-org-guardrails/compare/v0.5.0...v0.6.0
[0.5.0]: https://github.com/DustyStudy/aws-org-guardrails/compare/v0.4.0...v0.5.0
[0.4.0]: https://github.com/DustyStudy/aws-org-guardrails/compare/v0.3.0...v0.4.0
[0.3.0]: https://github.com/DustyStudy/aws-org-guardrails/compare/v0.2.1...v0.3.0
[0.2.1]: https://github.com/DustyStudy/aws-org-guardrails/compare/v0.2.0...v0.2.1
[0.2.0]: https://github.com/DustyStudy/aws-org-guardrails/compare/v0.1.1...v0.2.0
[0.1.1]: https://github.com/DustyStudy/aws-org-guardrails/compare/v0.1.0...v0.1.1
[0.1.0]: https://github.com/DustyStudy/aws-org-guardrails/releases/tag/v0.1.0
