variable "target_ids" {
  description = "Organization root, OU or account IDs to attach every enabled bundle to (r-xxxx, ou-xxxx-xxxxxxxx or a 12-digit account ID)."
  type        = list(string)

  validation {
    condition     = length(var.target_ids) > 0
    error_message = "target_ids must name at least one root, OU or account."
  }

  validation {
    condition = alltrue([
      for id in var.target_ids : can(regex("^(r-[0-9a-z]{4,32}|ou-[0-9a-z]{4,32}-[0-9a-z]{8,32}|[0-9]{12})$", id))
    ])
    error_message = "Each target must be a root (r-...), OU (ou-...-...) or 12-digit account ID."
  }
}

variable "enabled_bundles" {
  description = "SCP bundles to create and attach. Leave null for all of them. An empty set, an unknown name or a bundle that is turned off (region-restriction with enable_region_restriction = false) fails the plan."
  type        = set(string)
  default     = null

  # Checked here, not on the policy resource: with no valid bundle that
  # resource has no instances, so a precondition on it never runs and the
  # plan succeeds with zero SCPs.
  validation {
    condition     = var.enabled_bundles == null ? true : length(var.enabled_bundles) > 0
    error_message = "enabled_bundles cannot be empty, which would create no SCPs. Leave it null for every bundle."
  }

  # try(): the message is evaluated even when enabled_bundles is null.
  validation {
    condition     = var.enabled_bundles == null ? true : length(setsubtract(var.enabled_bundles, keys(local.available))) == 0
    error_message = "enabled_bundles names a bundle that does not exist or is turned off: ${join(", ", try(setsubtract(var.enabled_bundles, keys(local.available)), []))}. Available: ${join(", ", keys(local.available))}."
  }
}

variable "max_scps_per_target" {
  description = <<-EOT
    Per-target SCP limit the plan enforces. AWS raised the quota from 5 to
    10 in May 2026, in GovCloud too (checked live 2026-12-07); 5 stays the
    default as a conservative margin that leaves room for SCPs managed
    elsewhere. Set 10 to use the full quota.
  EOT
  type        = number
  default     = 5

  validation {
    condition     = contains([5, 10], var.max_scps_per_target)
    error_message = "max_scps_per_target must be 5 or 10, the AWS quotas before and after May 2026."
  }
}

variable "max_scp_characters" {
  description = <<-EOT
    Largest SCP bundle, in characters, the plan accepts. The default is the
    current AWS limit (10,240), which GovCloud has too (checked live
    2026-12-07). In a partition that still has the old 5,120-character
    limit, set 5120 so an oversized bundle fails at plan time instead of at
    apply.
  EOT
  type        = number
  default     = 10240

  validation {
    condition     = var.max_scp_characters >= 1 && var.max_scp_characters <= 10240 && floor(var.max_scp_characters) == var.max_scp_characters
    error_message = "max_scp_characters must be a whole number from 1 to 10240 (the AWS SCP size limit)."
  }
}

variable "other_scps_per_target" {
  description = <<-EOT
    SCPs already attached directly to each target outside this module
    (FullAWSAccess counts as one). The module refuses to plan an attachment
    that would go over max_scps_per_target.
  EOT
  type        = number
  default     = 1

  validation {
    condition     = var.other_scps_per_target >= 0 && floor(var.other_scps_per_target) == var.other_scps_per_target
    error_message = "other_scps_per_target must be a whole number, zero or more."
  }
}

variable "name_prefix" {
  description = "Prefix for the SCP names."
  type        = string
  default     = "guardrails"
}

variable "tags" {
  description = "Tags applied to every SCP."
  type        = map(string)
  default     = {}
}

# Passed through to the policies module; see modules/policies/variables.tf.

variable "exempt_principal_arns" {
  description = "IAM role ARN patterns the guardrails do not apply to (break-glass and security pipeline roles)."
  type        = list(string)

  # Checked here as well as in the policies module so the error points at
  # this module's input.
  validation {
    condition     = length(var.exempt_principal_arns) > 0
    error_message = "exempt_principal_arns needs at least one role (for example a break-glass role)."
  }
}

variable "allowed_regions" {
  description = "Regions workloads may use."
  type        = list(string)
  default     = ["us-east-1", "us-west-2"]
}

variable "enable_region_restriction" {
  description = "Create the region-restriction bundle."
  type        = bool
  default     = true
}

variable "deny_iam_user_credentials" {
  description = "Deny creating IAM users, access keys and console passwords."
  type        = bool
  default     = true
}

variable "deny_service_specific_credentials" {
  description = "Deny creating or resetting IAM service-specific credentials (Bedrock API keys, CodeCommit and Keyspaces passwords) outside exempt roles. Off by default."
  type        = bool
  default     = false
}

variable "require_imds_hop_limit_one" {
  description = "Deny launching an instance unless its IMDS hop limit is 1, so bridge-networked containers cannot fetch the instance role's credentials. Off by default; container hosts that need IMDS use 2. Auto Scaling and EKS managed node group launches are not covered."
  type        = bool
  default     = false
}

variable "deny_instance_protection_changes" {
  description = "Deny turning EC2 termination or stop protection on or off after launch, except for exempt roles. Off by default; list roles that manage it in instance_protection_exempt_principal_arns first. Protection set at launch is not covered."
  type        = bool
  default     = false
}

variable "instance_protection_exempt_principal_arns" {
  description = "Roles, besides exempt_principal_arns, that may change instance termination and stop protection."
  type        = list(string)
  default     = []
}

variable "deny_backup_destruction" {
  description = "Deny deleting AWS Backup recovery points, vaults, plans and selections, shortening lifecycles, changing vault policies, removing Vault Lock and unlocking EBS snapshots, except for exempt roles. Off by default; list roles that manage backups in backup_destruction_exempt_principal_arns first."
  type        = bool
  default     = false
}

variable "backup_destruction_exempt_principal_arns" {
  description = "Roles, besides exempt_principal_arns, that may still delete recovery points and change backup vaults, plans and selections."
  type        = list(string)
  default     = []
}

variable "deny_session_manager_preferences_changes" {
  description = "Deny creating, updating, deleting and sharing the Session Manager preferences document (SSM-SessionManagerRunShell) in every Region, except for exempt roles. Off by default; list roles that manage the preferences, including the role the AWS Config remediation runbook runs as, in session_manager_preferences_exempt_principal_arns first."
  type        = bool
  default     = false
}

variable "session_manager_preferences_exempt_principal_arns" {
  description = "Roles, besides exempt_principal_arns, that may still write the Session Manager preferences document."
  type        = list(string)
  default     = []
}

variable "deny_athena_results_bucket_outside_org" {
  description = "Deny S3 access to Athena default result bucket names (aws-athena-query-results-<account-id>-<region>) owned outside the organization. Off by default; check S3 data events for such buckets in outside accounts first."
  type        = bool
  default     = false
}

variable "deny_emr_log_bucket_outside_org" {
  description = "Deny S3 access to EMR default log bucket names (aws-logs-<account-id>-<region>) owned outside the organization. Off by default; check S3 data events for such buckets in outside accounts first."
  type        = bool
  default     = false
}

variable "deny_tagged_kms_keys_off_org_network" {
  description = "Deny using KMS keys tagged guardrails:network-perimeter=true except through organization VPC endpoints. Off by default; check CloudTrail for calls on those keys without a vpcEndpointId first."
  type        = bool
  default     = false
}

variable "deny_ses_to_iam_users" {
  description = "Deny every Amazon SES action to IAM users. Off by default; SES SMTP senders are IAM users and must be listed in ses_iam_user_exempt_principal_arns first."
  type        = bool
  default     = false
}

variable "ses_iam_user_exempt_principal_arns" {
  description = "IAM user ARN patterns still allowed to use SES when deny_ses_to_iam_users is true."
  type        = list(string)
  default     = []
}

variable "third_party_vendor_networks" {
  description = "Per outside vendor, the IAM role or user ARN patterns its credentials belong to and the source CIDRs it publishes; those principals are denied every action from any other address. Empty by default."
  type = map(object({
    principal_arns = list(string)
    source_cidrs   = list(string)
  }))
  default = {}
}

variable "deny_instance_credentials_outside_vpc" {
  description = "Deny EC2 instance role credentials used anywhere but through a VPC endpoint in the instance's own VPC or from instance_credential_egress_cidrs. Off by default; check CloudTrail for instance role calls without a vpcEndpointId first."
  type        = bool
  default     = false
}

variable "instance_credential_egress_cidrs" {
  description = "Public ranges instance role credentials may also be used from when deny_instance_credentials_outside_vpc is true. Empty means VPC endpoints only."
  type        = list(string)
  default     = []
}

variable "protected_role_name_prefixes" {
  description = "Role name prefixes only exempt principals may change."
  type        = list(string)
  default     = ["OrganizationAccountAccessRole", "security-"]
}
