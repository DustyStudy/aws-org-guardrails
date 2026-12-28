# NIST SP 800-53 Rev5 mapping

How each guardrail supports a NIST SP 800-53 Rev5 control. A guardrail is
technical enforcement for part of a control. None of them satisfies a
control on its own; each control also needs policy, procedure and evidence.

Each guardrail is one of three kinds, and evidence for a control should say
which:

- **Prevent:** the request is denied before anything changes. The SCP
  bundles, the permissions boundary, `identity-center` and
  `ai-ml-guardrails`.
- **Detect:** something already in place is reported, and nothing is
  changed. `ai-agent-iam-auditor` and `bedrock-cost-guardrails`.
- **Remediate:** a change is detected after the fact and undone.
  `bedrock-logging-enforcement` restores the logging configuration on a
  schedule, so logging can be off until the next run.
  `sagemaker-notebook-exposure` stops an exposed notebook and disables root
  access, but direct internet access cannot be changed in place, so those
  notebooks are kept stopped until someone recreates them.

| Control | Guardrail | Where |
|---------|-----------|-------|
| AC-2 Account Management | No IAM users, access keys, console passwords, SSH public keys or signing certificates outside exempt roles, and deactivated ones cannot be reactivated (so deactivating also needs an exempt role); people sign in through Identity Center groups | `core/DenyIamUserCredentials`, `identity-center` |
| AC-2, IA-2, IA-8 Account Management, Identification and Authentication | Existing SAML and OIDC identity providers cannot be rewritten or deleted outside exempt roles, so nobody can sign in as a role that trusts them (EKS cluster OIDC providers are left out) | `core/DenyIdentityProviderChanges`, permissions boundary |
| AC-2, IA-5 Authenticator Management | No Bedrock API keys, CodeCommit Git credentials or Keyspaces passwords minted or reset on existing IAM users outside exempt roles (opt-in) | `core/DenyServiceSpecificCredentials` |
| AC-2, IA-5 Authenticator Management, SC-5 Denial-of-service Protection | A leaked IAM user access key cannot send mail through SES or be converted into an SES SMTP password (opt-in; listed SMTP users exempt) | `core/DenySesToIamUsers` |
| AC-3, AC-4, SC-7, SA-9, IA-5 Access Enforcement, Information Flow Enforcement, Boundary Protection, External System Services, Authenticator Management | Credentials held by a listed outside vendor work only from the source ranges that vendor publishes, so a credential stolen in a breach of the vendor fails from elsewhere; code an attacker runs on the vendor's own machines is not covered (opt-in) | `core/DenyVendorOffNetwork<Name>` |
| AC-3, AC-6, SC-7, IA-5 Access Enforcement, Least Privilege, Boundary Protection, Authenticator Management | EC2 instance role credentials work only through a VPC endpoint in the instance's own VPC or from listed egress ranges, so credentials taken from instance metadata fail from an attacker's network; code run inside that VPC, and roles the instance assumes, are not covered (opt-in) | `core/DenyInstanceCredentialsOutsideVpc` (`deny_instance_credentials_outside_vpc`) |
| AC-3 Access Enforcement | Organization-wide deny statements enforced by Organizations regardless of identity policies | all SCP bundles |
| AC-3, AC-4, SC-7, SI-7 Access Enforcement, Information Flow Enforcement, Boundary Protection, Software and Information Integrity | Athena query results cannot be read from or written to a default-named result bucket (`aws-athena-query-results-<account-id>-<region>`) owned outside the organization (opt-in) | `data-and-compute/DenyAthenaResultsBucketOutsideOrg` |
| AC-3, AC-4, SC-7, IA-2 Access Enforcement, Information Flow Enforcement, Boundary Protection, Identification and Authentication | KMS keys tagged `guardrails:network-perimeter=true` cannot be used, granted, re-tagged or re-policied except through a VPC endpoint owned by the organization, so stolen credentials cannot call KMS on them from outside; reads through other services such as SSE-KMS S3 objects need that service's perimeter (opt-in) | `data-and-compute/DenyTaggedKmsKeysOffOrgNetwork` |
| AC-4, SC-7, SA-9(5), CM-7 Information Flow Enforcement, Boundary Protection, Processing and Storage Location, Least Functionality | Bedrock calls cannot route through global cross-Region inference profiles to Regions outside the data boundary (opt-in) | `ai-ml-guardrails/deny-bedrock-global-cross-region-inference` |
| AC-5 Separation of Duties | Security tooling, logging and protected roles can be changed only by named security roles; workload principals cannot grant themselves more | `core/DenyProtectedRoleChanges`, `security-services`, permissions boundary |
| AC-6 Least Privilege | Boundary caps delegated principals; permission sets require a boundary by default | permissions boundary, `identity-center` |
| AC-6, SC-7 Least Privilege, Boundary Protection | Instances launch with an IMDS hop limit of 1, so bridge-networked containers cannot fetch the instance role's credentials (opt-in; host-networked containers and launches by service-linked roles are not covered) | `data-and-compute/RequireImdsHopLimitOne` |
| AC-6(1) Authorize Access to Security Functions | Only exempt security roles can change CloudTrail, Config, GuardDuty, Security Hub and Access Analyzer | `security-services` |
| AC-6(5) Privileged Accounts | Member account root user denied; organization access role protected | `core/DenyRootUser`, `core/DenyProtectedRoleChanges` |
| AC-6(10) Prohibit Non-privileged Users from Executing Privileged Functions | Delegated principals cannot change Organizations or account settings, remove boundaries or modify roles outside their path | permissions boundary |
| AC-12 Session Termination | Identity Center sessions default to 1 hour, capped at 12 | `identity-center` |
| AU-9 Protection of Audit Information | CloudTrail trails, Config recorders, delivery channels, aggregators and retention cannot be stopped, deleted or reconfigured by workloads, and Config rules and conformance packs cannot be deleted (rewriting them with `PutConfigRule` stays open so teams can deploy their own rules). The trail's S3 bucket and KMS key in the log-archive account are not covered (see Not covered) | `security-services/ProtectAuditLogging` |
| AU-12 Audit Record Generation | Audit logging stays on in every account under the target OUs | `security-services/ProtectAuditLogging` |
| AU-2, AU-9, AU-12, AC-6, CM-3, CM-5, SI-4 Event Logging, Protection of Audit Information, Audit Record Generation, Least Privilege, Configuration Change Control, Access Restrictions for Change, System Monitoring | Opt-in: the Session Manager preferences document (`SSM-SessionManagerRunShell`: shell profile, run-as user, timeouts, session logging destinations) cannot be created, updated, deleted, shared or have its default version changed in any Region outside exempt roles. Session documents under other names, and tags on the preferences document, are not covered | `security-services/DenySessionManagerPreferencesChanges` (`deny_session_manager_preferences_changes`) |
| CM-5 Access Restrictions for Change | Guardrail roles, their prefix-named customer managed policies and the boundary policy are locked against change | `core/DenyProtectedRoleChanges`, `core/DenyProtectedPolicyChanges`, `DenyBoundaryPolicyChanges` |
| CM-6 Configuration Settings | IMDSv2 required at launch and locked afterwards | `data-and-compute` |
| CM-7 Least Functionality | Regional services limited to approved regions | `region-restriction` |
| CP-9 System Backup | Opt-in: recovery points, backup vaults, plans and selections cannot be deleted, backup plans or recovery point lifecycles changed, vault notifications removed or retargeted, Vault Lock removed or EBS snapshot locks changed outside exempt roles | `security-services/DenyBackupDestruction` (`deny_backup_destruction`) |
| SC-7 Boundary Protection | Account-level S3 Block Public Access cannot be turned off | `data-and-compute/ProtectAccountPublicAccessBlock` |
| SC-28 Protection of Information at Rest | EBS encryption by default cannot be disabled or moved to another default KMS key | `data-and-compute/ProtectEbsDefaultEncryption` |
| SI-4 System Monitoring | GuardDuty, Security Hub and Access Analyzer cannot be disabled or muted with suppression filters, trusted IP or entity lists, automation or archive rules, per-control disables, direct archiving or resolving of findings, cross-Region aggregator changes, or organization configuration and configuration policy changes. Analysts who triage findings do it from an exempt role | `security-services/ProtectThreatDetection` |

## Not covered

- Turning the services on. These guardrails keep CloudTrail, Config,
  GuardDuty and Security Hub from being turned off; enabling them
  organization-wide is a separate step.
- The organization trail's S3 bucket and KMS key in the log-archive
  account. Their names are set outside this repository; protect them with
  the bucket and key policies and Object Lock (see
  [DESIGN.md](DESIGN.md#cloudtrail-and-config-protections-apply-to-every-trail-and-recorder)).
- Privilege escalation through services that already run as a privileged
  role (`lambda:UpdateFunctionCode`, `ssm:SendCommand`/`StartSession`,
  `codebuild:StartBuild` with `buildspecOverride`). The permissions
  boundary closes IAM escalation paths only (see
  [DESIGN.md](DESIGN.md#the-boundary-allows--and-removes-escalation-paths)).
- Data perimeter controls (resource control policies). See the roadmap in
  [DESIGN.md](DESIGN.md#roadmap).
- Evidence collection. The SCP and boundary JSON and the Terraform state are
  the configuration evidence; collecting it on a schedule is out of scope.
