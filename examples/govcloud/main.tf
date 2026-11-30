# GovCloud (US) rollout. The modules and the ARNs below read the partition
# from the provider, so the only differences from the commercial example are
# the region, the FIPS endpoints and the us-gov-* allowed regions.
# The policies module rejects a mix of partitions at plan time.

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
provider "aws" {
  region            = "us-gov-west-1"
  use_fips_endpoint = true
}

provider "aws" {
  alias             = "workload"
  region            = "us-gov-west-1"
  use_fips_endpoint = true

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
  description = "GovCloud member account that receives the permissions boundary."
  type        = string
}

module "scp_baseline" {
  source = "../../modules/scp-baseline"

  target_ids = var.workload_ou_ids
  exempt_principal_arns = [
    "arn:${local.partition}:iam::*:role/security-breakglass",
    "arn:${local.partition}:iam::*:role/security-pipeline",
  ]
  allowed_regions = ["us-gov-west-1", "us-gov-east-1"]
}

module "boundary" {
  source = "../../modules/permission-boundary"

  providers = {
    aws = aws.workload
  }
}

output "scp_ids" {
  value = module.scp_baseline.policy_ids
}

output "boundary_arn" {
  value = module.boundary.policy_arn
}
