# Renders the policies module with fixed inputs so the Python policy tests
# can evaluate the exact JSON Terraform produces. No provider is involved,
# so `terraform plan` works offline and without credentials.

terraform {
  required_version = ">= 1.9"
}

variable "partition" {
  type    = string
  default = "aws"
}

variable "allowed_regions" {
  type    = list(string)
  default = ["us-east-1", "us-west-2"]
}

variable "deny_service_specific_credentials" {
  type    = bool
  default = false
}

variable "require_imds_hop_limit_one" {
  type    = bool
  default = false
}

variable "deny_instance_protection_changes" {
  type    = bool
  default = false
}

variable "instance_protection_exempt_principal_arns" {
  type    = list(string)
  default = []
}

variable "deny_athena_results_bucket_outside_org" {
  type    = bool
  default = false
}

variable "deny_emr_log_bucket_outside_org" {
  type    = bool
  default = false
}

variable "deny_tagged_kms_keys_off_org_network" {
  type    = bool
  default = false
}

variable "deny_ses_to_iam_users" {
  type    = bool
  default = false
}

variable "ses_iam_user_exempt_principal_arns" {
  type    = list(string)
  default = []
}

variable "deny_backup_destruction" {
  type    = bool
  default = false
}

variable "backup_destruction_exempt_principal_arns" {
  type    = list(string)
  default = []
}

variable "deny_session_manager_preferences_changes" {
  type    = bool
  default = false
}

variable "session_manager_preferences_exempt_principal_arns" {
  type    = list(string)
  default = []
}

variable "third_party_vendor_networks" {
  type = map(object({
    principal_arns = list(string)
    source_cidrs   = list(string)
  }))
  default = {}
}

variable "deny_instance_credentials_outside_vpc" {
  type    = bool
  default = false
}

variable "instance_credential_egress_cidrs" {
  type    = list(string)
  default = []
}

module "policies" {
  source = "../../../modules/policies"

  partition       = var.partition
  allowed_regions = var.allowed_regions
  exempt_principal_arns = [
    "arn:${var.partition}:iam::*:role/security-breakglass",
    "arn:${var.partition}:iam::*:role/security-pipeline",
  ]

  deny_service_specific_credentials      = var.deny_service_specific_credentials
  require_imds_hop_limit_one             = var.require_imds_hop_limit_one
  deny_athena_results_bucket_outside_org = var.deny_athena_results_bucket_outside_org
  deny_emr_log_bucket_outside_org        = var.deny_emr_log_bucket_outside_org
  deny_instance_protection_changes       = var.deny_instance_protection_changes

  instance_protection_exempt_principal_arns = var.instance_protection_exempt_principal_arns
  deny_tagged_kms_keys_off_org_network      = var.deny_tagged_kms_keys_off_org_network

  deny_ses_to_iam_users              = var.deny_ses_to_iam_users
  ses_iam_user_exempt_principal_arns = var.ses_iam_user_exempt_principal_arns

  deny_backup_destruction                  = var.deny_backup_destruction
  backup_destruction_exempt_principal_arns = var.backup_destruction_exempt_principal_arns

  deny_session_manager_preferences_changes          = var.deny_session_manager_preferences_changes
  session_manager_preferences_exempt_principal_arns = var.session_manager_preferences_exempt_principal_arns

  third_party_vendor_networks = var.third_party_vendor_networks

  deny_instance_credentials_outside_vpc = var.deny_instance_credentials_outside_vpc
  instance_credential_egress_cidrs      = var.instance_credential_egress_cidrs
}

output "scp_policies" {
  value = module.policies.scp_policies
}

output "permissions_boundary_policy" {
  value = module.policies.permissions_boundary_policy
}
