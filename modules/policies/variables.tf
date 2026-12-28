variable "partition" {
  description = "AWS partition the policies are rendered for: aws, aws-us-gov or aws-cn."
  type        = string
  default     = "aws"

  validation {
    condition     = contains(["aws", "aws-us-gov", "aws-cn"], var.partition)
    error_message = "partition must be one of aws, aws-us-gov or aws-cn."
  }
}

variable "exempt_principal_arns" {
  description = <<-EOT
    IAM role ARN patterns (wildcards allowed) that the SCP bundles do not apply
    to: typically a break-glass role and the pipeline role that manages
    security services. Use "*" for the account ID so one pattern covers every
    member account, e.g. arn:aws:iam::*:role/security-breakglass.
    Required for the SCP bundles; leave null to render only the permissions
    boundary (scp_policies is then empty).
  EOT
  type        = list(string)
  default     = null

  # An empty list would render SCPs with no escape hatch at all, so even the
  # team that owns the guardrails could not repair a broken CloudTrail trail.
  validation {
    condition     = var.exempt_principal_arns == null ? true : length(var.exempt_principal_arns) > 0
    error_message = "exempt_principal_arns needs at least one role (for example a break-glass role)."
  }

  validation {
    condition = var.exempt_principal_arns == null ? true : alltrue([
      for arn in var.exempt_principal_arns :
      can(regex("^arn:aws(-us-gov|-cn)?:iam::([*]|[0-9]{12}):role/.+$", arn))
    ])
    error_message = "Each exempt principal must be an IAM role ARN pattern such as arn:aws:iam::*:role/security-breakglass."
  }

  validation {
    condition = var.exempt_principal_arns == null ? true : alltrue([
      for arn in var.exempt_principal_arns : split(":", arn)[1] == var.partition
    ])
    error_message = "Every exempt principal ARN must use the same partition as var.partition."
  }

  # The exemption matches roles by name. If anyone could create or change a
  # role with that name, they could give themselves the exemption. Requiring
  # each exempt role to fall under a protected prefix (which denies
  # iam:CreateRole and every change to the role) closes that path.
  validation {
    condition = var.exempt_principal_arns == null ? true : alltrue([
      for arn in var.exempt_principal_arns : anytrue([
        for prefix in var.protected_role_name_prefixes :
        startswith(element(split(":role/", arn), 1), prefix)
      ])
    ])
    error_message = "Every exempt role name must start with one of protected_role_name_prefixes, or anyone could create a role with that name and inherit the exemption."
  }
}

variable "allowed_regions" {
  description = "Regions workloads may use. Requests to regional services anywhere else are denied."
  type        = list(string)
  default     = ["us-east-1", "us-west-2"]

  validation {
    condition     = length(var.allowed_regions) > 0
    error_message = "allowed_regions must name at least one region."
  }

  validation {
    condition = alltrue([
      for r in var.allowed_regions : can(regex("^[a-z]{2}(-gov)?-[a-z]+-[0-9]$", r))
    ])
    error_message = "allowed_regions entries must be region codes such as us-east-1 or us-gov-west-1."
  }

  validation {
    # Skipped when the region bundle is off: the permission-boundary module
    # renders only the boundary and leaves allowed_regions at its default.
    condition = !var.enable_region_restriction || alltrue([
      for r in var.allowed_regions : (var.partition == "aws-us-gov") == startswith(r, "us-gov-")
    ])
    error_message = "GovCloud (aws-us-gov) accepts only us-gov-* regions, and us-gov-* regions need partition aws-us-gov."
  }

  validation {
    # Skipped when the region bundle is off: the permission-boundary module
    # renders only the boundary and leaves allowed_regions at its default.
    condition = !var.enable_region_restriction || alltrue([
      for r in var.allowed_regions : (var.partition == "aws-cn") == startswith(r, "cn-")
    ])
    error_message = "China (aws-cn) accepts only cn-* regions, and cn-* regions need partition aws-cn."
  }
}

variable "enable_region_restriction" {
  description = "Render the region-restriction SCP bundle."
  type        = bool
  default     = true
}

variable "deny_iam_user_credentials" {
  description = "Deny creating IAM users, access keys and console passwords. Humans use IAM Identity Center; workloads use roles."
  type        = bool
  default     = true
}

variable "deny_service_specific_credentials" {
  description = <<-EOT
    Deny creating or resetting IAM service-specific credentials (Bedrock API
    keys, CodeCommit Git credentials, Amazon Keyspaces passwords) outside the
    exempt roles. Off by default: a pipeline that issues these credentials
    from a non-exempt role stops working.
  EOT
  type        = bool
  default     = false
}

variable "require_imds_hop_limit_one" {
  description = <<-EOT
    Deny launching an instance unless its IMDS hop limit is set to 1, so
    bridge-networked containers on it cannot fetch the instance role's
    credentials. Off by default: hosts whose containers need IMDS use a hop
    limit of 2, and launches that leave the hop limit unset are denied.
    Launches by service-linked roles (Auto Scaling, EKS managed node groups)
    are outside SCPs and not covered.
  EOT
  type        = bool
  default     = false
}

variable "deny_instance_protection_changes" {
  description = <<-EOT
    Deny turning EC2 termination protection or stop protection on or off
    after launch, so stolen credentials cannot lock mining instances against
    deletion or the isolation playbook's stop. Off by default: list roles
    that manage these settings today (for example a Terraform deploy role
    with disable_api_termination) in instance_protection_exempt_principal_arns
    first. Protection set at launch is not covered.
  EOT
  type        = bool
  default     = false
}

variable "instance_protection_exempt_principal_arns" {
  description = "Roles, besides exempt_principal_arns, that may change instance termination and stop protection when deny_instance_protection_changes is set. ARN patterns allowed; each name must start with one of protected_role_name_prefixes."
  type        = list(string)
  default     = []

  validation {
    condition = alltrue([
      for arn in var.instance_protection_exempt_principal_arns :
      can(regex("^arn:aws(-us-gov|-cn)?:iam::([*]|[0-9]{12}):role/.+$", arn)) && split(":", arn)[1] == var.partition
    ])
    error_message = "Each instance protection exempt principal must be an IAM role ARN pattern in var.partition, such as arn:aws:iam::*:role/security-platform-deploy."
  }

  # As with exempt_principal_arns: a name anyone can create or change would
  # hand them the exemption.
  validation {
    condition = alltrue([
      for arn in var.instance_protection_exempt_principal_arns : anytrue([
        for prefix in var.protected_role_name_prefixes :
        startswith(element(split(":role/", arn), 1), prefix)
      ])
    ])
    error_message = "Every instance protection exempt role name must start with one of protected_role_name_prefixes, or anyone could create a role with that name and inherit the exemption."
  }
}

variable "deny_athena_results_bucket_outside_org" {
  description = <<-EOT
    Deny reading and writing objects in buckets named like the Athena
    default result bucket (aws-athena-query-results-<account-id>-<region>)
    when the bucket is owned outside this organization, so a pre-created
    look-alike bucket cannot capture or change query results. Off by
    default: first confirm in S3 data events that no workload uses such a
    bucket in an account outside the organization.
  EOT
  type        = bool
  default     = false
}

variable "deny_emr_log_bucket_outside_org" {
  description = <<-EOT
    Deny reading and writing objects in buckets named like the EMR default
    log bucket (aws-logs-<account-id>-<region>) when the bucket is owned
    outside this organization, so a pre-created look-alike bucket cannot
    capture cluster logs. Off by default: first confirm in S3 data events
    that no workload uses such a bucket in an account outside the
    organization.
  EOT
  type        = bool
  default     = false
}

variable "deny_tagged_kms_keys_off_org_network" {
  description = <<-EOT
    Deny signing, decrypting, granting, re-tagging and key-policy changes on
    KMS keys tagged guardrails:network-perimeter=true unless the call comes
    through a VPC endpoint owned by an account in the caller's organization,
    so credentials stolen from a laptop cannot use those keys from outside.
    Off by default: tag only keys whose callers all run behind organization
    VPC endpoints, after checking CloudTrail for calls on them without a
    vpcEndpointId.
  EOT
  type        = bool
  default     = false
}

variable "deny_ses_to_iam_users" {
  description = <<-EOT
    Deny every Amazon SES action to IAM users and to the sessions their keys
    mint with sts:GetFederationToken, so a leaked access key cannot send
    mail, verify a sender or be turned into an SES SMTP password. Off by
    default: SES SMTP credentials are IAM users, so first list the senders
    that must keep working in ses_iam_user_exempt_principal_arns.
  EOT
  type        = bool
  default     = false
}

variable "ses_iam_user_exempt_principal_arns" {
  description = "IAM user ARN patterns still allowed to use SES when deny_ses_to_iam_users is true (SES SMTP users). Wildcards allowed, but not a name made only of wildcards; keep it short. Covers the user's own keys only: sessions an exempt user mints with sts:GetFederationToken (arn:<partition>:sts::<account>:federated-user/<name>) stay denied."
  type        = list(string)
  default     = []
  nullable    = false

  validation {
    condition = alltrue([
      for arn in var.ses_iam_user_exempt_principal_arns :
      can(regex("^arn:aws(-us-gov|-cn)?:iam::([*]|[0-9]{12}):user/.+$", arn))
    ])
    error_message = "Each exemption must be an IAM user ARN pattern such as arn:aws:iam::*:user/ses-smtp-*."
  }

  validation {
    # A name made only of wildcards (user/*, user/?*, user/*/*) would exempt
    # every IAM user and turn the deny into a no-op.
    condition = alltrue([
      for arn in var.ses_iam_user_exempt_principal_arns : !can(regex(":user/[*?/]+$", arn))
    ])
    error_message = "Each exemption must name specific IAM users, such as arn:aws:iam::*:user/ses-smtp-*. A name made only of wildcards exempts every IAM user."
  }

  validation {
    condition = alltrue([
      for arn in var.ses_iam_user_exempt_principal_arns : split(":", arn)[1] == var.partition
    ])
    error_message = "Every exempt IAM user ARN must use the same partition as var.partition."
  }
}

variable "third_party_vendor_networks" {
  description = <<-EOT
    Outside vendors, such as AI platforms, that hold credentials for this
    organization. For each vendor, list the IAM role or user ARN patterns its
    credentials belong to and the source IP ranges it publishes for calls to
    AWS. Each entry adds a core statement denying those principals access
    from any other address, so a credential copied out of the vendor in a
    breach does not work from the attacker's network. List every role the
    vendor chains into as well: sessions minted on the vendor network carry
    the destination role's ARN. Leave out vendors that publish no fixed
    ranges or reach AWS through a VPC endpoint, and check the patterns match
    only the vendor's principals. The key becomes part of the statement Sid:
    letters and digits only.
  EOT
  type = map(object({
    principal_arns = list(string)
    source_cidrs   = list(string)
  }))
  default  = {}
  nullable = false

  validation {
    condition     = alltrue([for name in keys(var.third_party_vendor_networks) : can(regex("^[A-Za-z0-9]{1,40}$", name))])
    error_message = "Vendor names become a statement Sid: 1-40 letters and digits."
  }

  validation {
    condition = alltrue([
      for v in values(var.third_party_vendor_networks) : length(v.principal_arns) > 0 && length(v.source_cidrs) > 0
    ])
    error_message = "Each vendor needs at least one principal ARN and one source CIDR."
  }

  validation {
    # A name made only of wildcards (role/*, role/?*, role/*/*) would cut
    # every principal off the network, not just the vendor's.
    condition = alltrue(flatten([
      for v in values(var.third_party_vendor_networks) : [
        for arn in v.principal_arns :
        can(regex("^arn:${var.partition}:iam::([*]|[0-9]{12}):(role|user)/.+$", arn)) && !can(regex(":(role|user)/[*?/]+$", arn))
      ]
    ]))
    error_message = "Each vendor principal must be an IAM role or user ARN pattern in var.partition naming only the vendor's principals, such as arn:<partition>:iam::*:role/vendor-fireworks-*."
  }

  validation {
    # A /0 range would allow every address and make the statement a no-op.
    condition = alltrue(flatten([
      for v in values(var.third_party_vendor_networks) : [
        for cidr in v.source_cidrs : can(cidrhost(cidr, 0)) && !endswith(cidr, "/0")
      ]
    ]))
    error_message = "Each source range must be a CIDR such as 203.0.113.0/24, and not /0."
  }
}

variable "deny_instance_credentials_outside_vpc" {
  description = <<-EOT
    Deny every action to EC2 instance role credentials used anywhere but
    through a VPC endpoint in the instance's own VPC, or from a range in
    instance_credential_egress_cidrs, so credentials taken from instance
    metadata fail on an attacker's machine. Off by default: it cuts off
    instances that reach AWS through an unlisted public address or through
    VPC endpoints shared from another VPC. First check CloudTrail for
    instance role calls without a vpcEndpointId.
  EOT
  type        = bool
  default     = false
}

variable "instance_credential_egress_cidrs" {
  description = "Public IPv4 and IPv6 ranges (NAT gateways, Elastic IPs, egress proxies) instance role credentials may also be used from when deny_instance_credentials_outside_vpc is set. Empty means VPC endpoints only. List only addresses this organization controls: the credentials of every instance work from them."
  type        = list(string)
  default     = []
  nullable    = false

  validation {
    # A /0 range would allow every address and make the statement a no-op.
    condition = alltrue([
      for cidr in var.instance_credential_egress_cidrs : can(cidrhost(cidr, 0)) && !endswith(cidr, "/0")
    ])
    error_message = "Each egress range must be a CIDR such as 203.0.113.0/24, and not /0."
  }
}

variable "protected_role_name_prefixes" {
  description = "Role name prefixes that only exempt principals may modify or delete (the org access role, security tooling roles and so on)."
  type        = list(string)
  default     = ["OrganizationAccountAccessRole", "security-"]

  validation {
    condition     = alltrue([for p in var.protected_role_name_prefixes : length(trimspace(p)) > 0])
    error_message = "protected_role_name_prefixes entries cannot be empty; an empty prefix would protect every role."
  }

  validation {
    # The exempt role lists only require a name that starts with one of these
    # prefixes, so "*" here would let role/* through and exempt every role.
    condition     = alltrue([for p in var.protected_role_name_prefixes : !can(regex("^[*?/]+$", p))])
    error_message = "protected_role_name_prefixes entries cannot be only wildcards; an exemption for role/* would then be accepted and exempt every role."
  }
}

variable "boundary_policy_name" {
  description = "Name of the customer managed policy used as the permissions boundary. Must match the name the permission-boundary module creates in each account."
  type        = string
  default     = "workload-permissions-boundary"
}

variable "boundary_policy_path" {
  description = "IAM path of the permissions boundary policy."
  type        = string
  default     = "/"

  validation {
    condition     = startswith(var.boundary_policy_path, "/") && endswith(var.boundary_policy_path, "/")
    error_message = "boundary_policy_path must start and end with a slash."
  }
}

variable "delegated_role_path" {
  description = "IAM path under which boundary-bound principals may create, change and pass roles, and change users and customer managed policies."
  type        = string
  default     = "/workload/"

  validation {
    condition     = startswith(var.delegated_role_path, "/") && endswith(var.delegated_role_path, "/") && var.delegated_role_path != "/"
    error_message = "delegated_role_path must start and end with a slash and cannot be \"/\" (that would include every role)."
  }

  # "/*/" renders role/*/*, which puts every pathed role in the delegated
  # set, including aws-reserved/sso.amazonaws.com/*.
  validation {
    condition     = !can(regex("[*?]", var.delegated_role_path))
    error_message = "delegated_role_path cannot contain the wildcards * or ?: a pattern such as \"/*/\" would include every pathed role, the Identity Center roles among them."
  }
}

variable "service_linked_role_services" {
  description = <<-EOT
    Service principals for which boundary-bound principals may create
    service-linked roles, such as ecs.amazonaws.com. A team adopting a service
    that needs a new service-linked role either adds it here or asks the
    platform team to create the role once per account.
  EOT
  type        = list(string)
  default = [
    "autoscaling.amazonaws.com",
    "ecs.amazonaws.com",
    "eks.amazonaws.com",
    "eks-nodegroup.amazonaws.com",
    "elasticache.amazonaws.com",
    "elasticloadbalancing.amazonaws.com",
    "rds.amazonaws.com",
    "spot.amazonaws.com",
  ]
  nullable = false

  validation {
    condition     = alltrue([for s in var.service_linked_role_services : can(regex("^[a-z0-9.-]+[.]amazonaws[.]com$", s))])
    error_message = "service_linked_role_services entries must be service principals such as ecs.amazonaws.com."
  }
}

variable "deny_backup_destruction" {
  description = <<-EOT
    Deny deleting AWS Backup recovery points, vaults, plans and selections,
    shortening recovery point lifecycles, changing vault access policies,
    removing Vault Lock, opting resource types out of AWS Backup and
    unlocking EBS snapshots, so stolen credentials cannot destroy backups
    before ransomware. Off by default: list roles that manage backups today
    in backup_destruction_exempt_principal_arns first. Direct
    ec2:DeleteSnapshot and rds:Delete*Snapshot are not covered (AWS Backup's
    own service role needs them for lifecycle expiry); use Vault Lock.
  EOT
  type        = bool
  default     = false
}

variable "backup_destruction_exempt_principal_arns" {
  description = "Roles, besides exempt_principal_arns, that may still delete recovery points and change backup vaults, plans and selections when deny_backup_destruction is set. ARN patterns allowed; each name must start with one of protected_role_name_prefixes."
  type        = list(string)
  default     = []

  validation {
    condition = alltrue([
      for arn in var.backup_destruction_exempt_principal_arns :
      can(regex("^arn:aws(-us-gov|-cn)?:iam::([*]|[0-9]{12}):role/.+$", arn)) && split(":", arn)[1] == var.partition
    ])
    error_message = "Each backup destruction exempt principal must be an IAM role ARN pattern in var.partition, such as arn:aws:iam::*:role/security-backup-admin."
  }

  # As with exempt_principal_arns: a name anyone can create or change would
  # hand them the exemption.
  validation {
    condition = alltrue([
      for arn in var.backup_destruction_exempt_principal_arns : anytrue([
        for prefix in var.protected_role_name_prefixes :
        startswith(element(split(":role/", arn), 1), prefix)
      ])
    ])
    error_message = "Every backup destruction exempt role name must start with one of protected_role_name_prefixes, or anyone could create a role with that name and inherit the exemption."
  }
}

variable "deny_session_manager_preferences_changes" {
  description = <<-EOT
    Deny creating, updating, deleting, sharing and changing the default
    version of the Session Manager preferences document
    (SSM-SessionManagerRunShell) in every Region, so nobody outside the
    exempt roles can change the shell profile, run-as user, timeouts or
    session logging destinations (CVE-2026-134070). Off by default: with it
    on, the Session Manager preferences console page, the AWS Config
    remediation runbook
    AWSConfigRemediation-EnableSystemsManagerSessionManagerAuditLogsToS3 and
    any other automation that writes the document fail unless they run as a
    role in session_manager_preferences_exempt_principal_arns. Session
    documents under other names are not covered.
  EOT
  type        = bool
  default     = false
}

variable "session_manager_preferences_exempt_principal_arns" {
  description = "Roles, besides exempt_principal_arns, that may still write the Session Manager preferences document when deny_session_manager_preferences_changes is set. ARN patterns allowed; each name must start with one of protected_role_name_prefixes."
  type        = list(string)
  default     = []

  validation {
    condition = alltrue([
      for arn in var.session_manager_preferences_exempt_principal_arns :
      can(regex("^arn:aws(-us-gov|-cn)?:iam::([*]|[0-9]{12}):role/.+$", arn)) && split(":", arn)[1] == var.partition
    ])
    error_message = "Each Session Manager preferences exempt principal must be an IAM role ARN pattern in var.partition, such as arn:aws:iam::*:role/security-ssm-preferences."
  }

  # As with exempt_principal_arns: a name anyone can create or change would
  # hand them the exemption.
  validation {
    condition = alltrue([
      for arn in var.session_manager_preferences_exempt_principal_arns : anytrue([
        for prefix in var.protected_role_name_prefixes :
        startswith(element(split(":role/", arn), 1), prefix)
      ])
    ])
    error_message = "Every Session Manager preferences exempt role name must start with one of protected_role_name_prefixes, or anyone could create a role with that name and inherit the exemption."
  }
}
