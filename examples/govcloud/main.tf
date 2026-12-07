# GovCloud (US) rollout from the management account, with the same three
# parts as the commercial example: SCP bundles on the workload OUs, the
# permissions boundary in one member account, and Identity Center
# permission sets that carry that boundary. It differs only in the region,
# the FIPS endpoints and the allowed regions. The modules and the ARNs below
# read the partition from the provider, and the policies module rejects a
# mix of partitions at plan time.

terraform {
  required_version = ">= 1.9"

  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = ">= 5.0, < 7.0"
    }
  }
}

# FIPS 140 validated endpoints, required for most GovCloud workloads.
# With use_fips_endpoint on, an IAM Identity Center (SSO) profile can fail to
# refresh its token, because the SDK looks for a FIPS SSO portal host
# (portal.sso-fips.us-gov-west-1) that does not exist. Use a
# credential_process profile or role credentials instead.
# Identity Center's home region is us-gov-west-1, so the default provider
# also reads the instance.
provider "aws" {
  region            = "us-gov-west-1"
  use_fips_endpoint = true
}

provider "aws" {
  alias             = "workload"
  region            = "us-gov-west-1"
  use_fips_endpoint = true

  # OrganizationAccountAccessRole exists only in accounts created through
  # Organizations (CreateGovCloudAccount), not in invited accounts.
  assume_role {
    role_arn = "arn:${local.partition}:iam::${var.workload_account_id}:role/OrganizationAccountAccessRole"
  }
}

# Read through the default provider, which the workload provider's
# assume_role can depend on.
data "aws_partition" "current" {}

locals {
  partition = data.aws_partition.current.partition
}

variable "workload_ou_ids" {
  description = "GovCloud OUs that receive the SCP bundles."
  type        = list(string)
}

variable "workload_account_id" {
  description = "GovCloud member account that receives the permissions boundary and the Developer assignment."
  type        = string
}

variable "developer_group_id" {
  description = "Identity Store group ID for developers."
  type        = string
}

variable "auditor_group_id" {
  description = "Identity Store group ID for auditors."
  type        = string
}

data "aws_ssoadmin_instances" "this" {}

module "scp_baseline" {
  source = "../../modules/scp-baseline"

  target_ids = var.workload_ou_ids
  exempt_principal_arns = [
    "arn:${local.partition}:iam::*:role/security-breakglass",
    "arn:${local.partition}:iam::*:role/security-pipeline",
  ]
  # aws-us-gov has only these two regions and GovCloud credentials cannot
  # call commercial ones, so allowing both makes region-restriction deny
  # nothing. Allow a single region to restrict, or set
  # enable_region_restriction = false to free an SCP slot.
  allowed_regions = ["us-gov-west-1", "us-gov-east-1"]
}

module "boundary" {
  source = "../../modules/permission-boundary"

  providers = {
    aws = aws.workload
  }
}

module "identity_center" {
  source = "../../modules/identity-center"

  instance_arn = one(data.aws_ssoadmin_instances.this.arns)

  permission_sets = {
    Developer = {
      description         = "Build and run workloads inside the permissions boundary"
      managed_policy_arns = ["arn:${local.partition}:iam::aws:policy/PowerUserAccess"]
      permissions_boundary = {
        customer_managed_policy = {
          name = module.boundary.policy_name
          path = module.boundary.policy_path
        }
      }
    }
    SecurityAuditor = {
      description         = "Read-only security review"
      session_duration    = "PT4H"
      managed_policy_arns = ["arn:${local.partition}:iam::aws:policy/SecurityAudit", "arn:${local.partition}:iam::aws:policy/job-function/ViewOnlyAccess"]
      permissions_boundary = {
        managed_policy_arn = "arn:${local.partition}:iam::aws:policy/ReadOnlyAccess"
      }
    }
  }

  account_assignments = [
    { permission_set = "Developer", principal_id = var.developer_group_id, account_id = var.workload_account_id },
    { permission_set = "SecurityAuditor", principal_id = var.auditor_group_id, account_id = var.workload_account_id },
  ]
}

output "scp_ids" {
  value = module.scp_baseline.policy_ids
}

output "boundary_arn" {
  value = module.boundary.policy_arn
}

output "permission_set_arns" {
  value = module.identity_center.permission_set_arns
}
