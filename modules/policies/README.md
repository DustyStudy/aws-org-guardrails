# policies

Renders the SCP bundles and the permissions boundary as JSON. It has no
provider and creates no resources, so `terraform plan` renders the real
policy text offline. The other modules call it, and the Python tests read its
output to evaluate the policies.

## Inputs

| Name | Default | Description |
|------|---------|-------------|
| `partition` | `"aws"` | `aws`, `aws-us-gov` or `aws-cn`. Every ARN in the output uses it. |
| `exempt_principal_arns` | `null` | Role ARN patterns the SCPs do not apply to. Required for SCPs; with `null` only the boundary renders. |
| `allowed_regions` | `["us-east-1", "us-west-2"]` | Regions workloads may use. Must match the partition. |
| `enable_region_restriction` | `true` | Render the `region-restriction` bundle. |
| `deny_iam_user_credentials` | `true` | Deny IAM users, access keys and console passwords. |
| `deny_service_specific_credentials` | `false` | Deny creating or resetting service-specific credentials (Bedrock API keys, CodeCommit Git credentials, Keyspaces passwords) outside exempt roles. Breaks pipelines that issue them from other roles. |
| `require_imds_hop_limit_one` | `false` | Deny launching an instance unless its IMDS hop limit is 1, so bridge-networked containers on it cannot fetch the instance role's credentials. Host-networked containers still can. Launches that leave the hop limit unset are denied too. Breaks pipelines and node provisioners such as Karpenter that launch with a hop limit of 2 from a non-exempt role. Auto Scaling and EKS managed node groups launch through service-linked roles, which SCPs do not restrict, so those launches are neither broken nor covered. |
| `deny_athena_results_bucket_outside_org` | `false` | Deny object reads and writes, `ListBucket` and `GetBucketLocation` on buckets named `aws-athena-query-results-<account-id>-<region>` owned outside the organization (Athena result bucket sniping, CVE-2026-118029). Buckets in standalone accounts are denied too. Breaks only workloads that use such a bucket in an outside account. No exemption. |
| `deny_emr_log_bucket_outside_org` | `false` | Deny object reads and writes, `ListBucket` and `GetBucketLocation` on buckets named `aws-logs-<account-id>-<region>` owned outside the organization (EMR log bucket sniping, CVE-2026-127119). Buckets in standalone accounts are denied too. Breaks only workloads that use such a bucket in an outside account. No exemption. |
| `deny_instance_protection_changes` | `false` | Deny turning EC2 termination or stop protection on or off after launch (`ec2:ModifyInstanceAttribute` on an instance), so stolen credentials cannot lock mining instances against deletion or against the isolation playbook's stop (Amazon, 2025-12-16). Exempt roles and `instance_protection_exempt_principal_arns` keep it. Not covered: protection set at launch through `RunInstances` or a launch template, which has no condition key. Breaks deploy roles, such as Terraform with `disable_api_termination`, that change it after launch from a role not listed. Adds about 1,000 characters to `data-and-compute`. |
| `instance_protection_exempt_principal_arns` | `[]` | Roles, besides `exempt_principal_arns`, that may still change instance termination and stop protection. |
| `deny_backup_destruction` | `false` | Deny deleting AWS Backup recovery points, vaults, plans and selections, shortening recovery point lifecycles, disassociating continuous backups, changing vault access policies, removing Vault Lock, opting resource types out (`UpdateRegionSettings`) and unlocking EBS snapshots, so stolen credentials cannot destroy backups before ransomware (Amazon, 2026-02-20). Goes in `security-services`. Exempt roles and `backup_destruction_exempt_principal_arns` keep it. Not covered: direct `ec2:DeleteSnapshot` and `rds:Delete*Snapshot`, because AWS Backup expires EBS and RDS recovery points through the customer's backup service role; use Vault Lock for those. Breaks backup administration and Terraform destroys of backup resources from roles not listed. |
| `backup_destruction_exempt_principal_arns` | `[]` | Roles, besides `exempt_principal_arns`, that may still delete recovery points and change backup vaults, plans and selections. |
| `deny_session_manager_preferences_changes` | `false` | Deny `ssm:CreateDocument`, `UpdateDocument`, `UpdateDocumentDefaultVersion`, `DeleteDocument` and `ModifyDocumentPermission` on the Session Manager preferences document `SSM-SessionManagerRunShell` in every Region, so the shell profile, run-as user, timeouts and session logging destinations cannot be changed, and the document cannot be created where it does not exist yet (CVE-2026-134070). Goes in `security-services`. Exempt roles and `session_manager_preferences_exempt_principal_arns` keep it. Not covered: session documents under other names, tags on the preferences document (matters only where access is tag-based), and the log bucket, log group and key the preferences point at. Breaks the Session Manager preferences console page, the AWS Config remediation runbook `AWSConfigRemediation-EnableSystemsManagerSessionManagerAuditLogsToS3` and any other automation that writes the document from roles not listed. Does not replace moving to the fixed runbook revision or reviewing the document in every Region. |
| `session_manager_preferences_exempt_principal_arns` | `[]` | Roles, besides `exempt_principal_arns`, that may still write the Session Manager preferences document. Do not list a role that untrusted users can run an earlier runbook revision as. |
| `deny_tagged_kms_keys_off_org_network` | `false` | Deny signing, decrypting, grants, key-policy and tag changes on KMS keys tagged `guardrails:network-perimeter=true` unless the call comes through a VPC endpoint owned by the organization (stolen laptop credentials, Binance 2026). AWS service calls on the caller's behalf are skipped (so SSE-KMS reads through S3 are not covered), existing replicas must be tagged too; exempt roles keep access. Breaks any caller of a tagged key that reaches KMS over the public endpoint, including people using the console or CLI from a laptop. |
| `deny_ses_to_iam_users` | `false` | Deny every SES action to IAM users and to the `sts:GetFederationToken` sessions their keys mint (leaked keys used for SES and SMTP abuse). Roles and Identity Center sessions are not matched. Breaks SES SMTP senders that are not exempted. |
| `ses_iam_user_exempt_principal_arns` | `[]` | IAM user ARN patterns that keep SES, such as `arn:aws:iam::*:user/ses-smtp-*`. Covers the user's own keys only: `GetFederationToken` sessions of an exempt user (`arn:<partition>:sts::<account>:federated-user/<name>`) stay denied. A name made only of wildcards (`user/*`) is rejected. |
| `third_party_vendor_networks` | `{}` | Per outside vendor, the role or user ARN patterns its credentials belong to (`principal_arns`) and the source CIDRs it publishes (`source_cidrs`). Each entry adds a core statement denying those principals access from any other address, so a credential stolen from the vendor (Fireworks AI, 2026) fails from the attacker's network. AWS service calls on the caller's behalf are skipped; exempt roles are unaffected. Breaks the vendor if its egress ranges change or it reaches AWS through a VPC endpoint, and does not stop an attacker running code on the vendor's own machines. List roles the vendor chains into too: their sessions carry their own ARN. |
| `deny_instance_credentials_outside_vpc` | `false` | Deny every action to EC2 instance role credentials unless the call goes through a VPC endpoint in the instance's own VPC or comes from `instance_credential_egress_cidrs`, so credentials taken from instance metadata fail on an attacker's machine (AWS, 2026-12-19). Goes in `core`. Exempt roles, other principals (Lambda, IAM users, Identity Center) and calls AWS services make for the instance are not matched. Read [Before you restrict instance credentials](#before-you-restrict-instance-credentials) first. |
| `instance_credential_egress_cidrs` | `[]` | Public IPv4 and IPv6 ranges (NAT gateways, Elastic IPs, egress proxies) instance role credentials may also be used from. Empty means VPC endpoints only. A `/0` range is rejected. List only addresses you control: every instance's credentials work from all of them. |
| `protected_role_name_prefixes` | `["OrganizationAccountAccessRole", "security-"]` | Roles only exempt principals may change. A prefix made only of wildcards is rejected. |
| `boundary_policy_name` | `"workload-permissions-boundary"` | Boundary policy name the boundary refers to itself by. |
| `boundary_policy_path` | `"/"` | Boundary policy path. |
| `delegated_role_path` | `"/workload/"` | Path where bounded principals may manage and pass roles, and change users and customer managed policies. A literal path: `/` and the wildcards `*` and `?` are rejected. Only principals that carry this boundary may live under it (see below). |
| `service_linked_role_services` | ECS, EKS, ELB, RDS, Auto Scaling and others | Services whose service-linked roles bounded principals may create. |

## Before you restrict instance credentials

`deny_instance_credentials_outside_vpc` denies every action, so an instance
on an unexpected network path loses all AWS access, Systems Manager
included. These break:

- instances that reach a public AWS endpoint from an address not in
  `instance_credential_egress_cidrs`. This includes services with no VPC
  endpoint in the instance's Region, and IPv6 egress when only IPv4 ranges
  are listed;
- instances that use interface endpoints shared from a central VPC.
  `aws:SourceVpc` is then the central VPC, not the instance's, and an egress
  range does not help because endpoint calls carry no `aws:SourceIp`;
- AWS services and agents that take the instance role's credentials and call
  from their own network without `aws:ViaAWSService`. AWS documents a
  separate key, `aws:ViaAWSMCPService`, for its managed MCP servers; the
  statement does not check it.

To roll out, search CloudTrail for events with
`userIdentity.sessionContext.ec2RoleDelivery` set, and list those whose
`vpcEndpointId` is missing or belongs to another VPC and whose
`sourceIPAddress` is not one of your egress ranges. Ignore those whose
`sourceIPAddress` is an AWS service name. Data events (S3 objects,
for example) appear only if the trail records them. Add the missing endpoints
or ranges, attach to a test OU, then widen. To roll back, set the variable to
`false` and apply from a role that is not an instance role affected by it.

Not covered: the management account, which SCPs do not affect; code the
attacker runs in the instance's VPC or behind a listed egress address; roles
the instance assumes, whose sessions do not carry the instance keys;
container credentials (EKS IRSA and Pod Identity, ECS task roles); and
`sts:GetCallerIdentity`, which cannot be denied. Require IMDSv2 as well: the
statement limits stolen credentials, not the theft.

## Permissions boundary

The boundary allows everything except the paths to privilege escalation.
Among other things, a bounded principal cannot:

- create a role or user, or set a boundary, unless it is this boundary;
- remove or edit this boundary;
- change, pass or delete roles and users outside `delegated_role_path`;
- attach, detach, put or delete policies on, or change the trust policy
  of, a role or user that does not carry this boundary, even under
  `delegated_role_path`;
- change groups, identity providers, customer managed policies outside
  `delegated_role_path`, AWS Organizations, AWS Account settings, the IAM
  account password policy, the account alias or the STS global endpoint
  token version.

Only principals that carry this boundary may live under
`delegated_role_path`. `iam:PassRole` and the user credential actions
(`CreateAccessKey`, `CreateLoginProfile`, `CreateServiceSpecificCredential`
and the rest) have no `iam:PermissionsBoundary` condition key, so the
boundary checks them by path only. A pipeline without this boundary that
creates a role or user under the delegated path hands bounded principals a
principal they can pass to a service or mint credentials for. Create
unbounded principals on another path.

## Outputs

| Name | Description |
|------|-------------|
| `scp_policies` | Map of bundle name to minified SCP JSON. |
| `permissions_boundary_policy` | Boundary policy JSON. |
| `boundary_policy_arn_template` | Boundary ARN with `${aws:PrincipalAccount}` in place of the account ID. |
