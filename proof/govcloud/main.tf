# GovCloud live proof: the guardrails in an aws-us-gov organization. This stack
# adds, for one member account:
#
# - the permissions boundary and the test principals the probes need;
# - phase "baseline": all four scp-baseline bundles. Region-restriction allows
#   only us-gov-west-1, so the region deny can be probed inside the partition;
# - phase "ai-ml": every AI/ML SCP, plus the core and data-and-compute bundles
#   that proof/run2/probe.py also tests;
# - one Identity Center permission set carrying the boundary.
#
# Proof-only. Everything here is attached to a single account and is removed
# by terraform destroy. See README.md for the run order and probes.

terraform {
  required_version = ">= 1.9"

  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = ">= 5.0, < 7.0"
    }
  }
}

variable "management_profile" {
  description = "AWS CLI profile for the GovCloud organization management account."
  type        = string
}

variable "sandbox_profile" {
  description = "AWS CLI profile for an exempt administrator in the member account under test."
  type        = string
}

variable "sso_user_name" {
  description = "Identity Center user that receives the proof permission set in the member account."
  type        = string
}

variable "phase" {
  description = "Which SCPs to attach: baseline (for proof/probe.py) or ai-ml (for proof/run2/probe.py). Together they exceed the 10 SCPs an account can have."
  type        = string

  validation {
    condition     = contains(["baseline", "ai-ml"], var.phase)
    error_message = "phase must be baseline or ai-ml."
  }
}

variable "region" {
  description = "GovCloud region the stack and the probes run in."
  type        = string
  default     = "us-gov-west-1"
}

variable "exempt_principal_arns" {
  description = "The organization's exempt principals, so the account-level region bundle exempts the same principals as the root bundles."
  type        = list(string)
}

variable "protected_role_name_prefixes" {
  description = "The organization's protected role name prefixes."
  type        = list(string)
}

provider "aws" {
  profile           = var.management_profile
  region            = var.region
  use_fips_endpoint = true
}

provider "aws" {
  alias             = "sandbox"
  profile           = var.sandbox_profile
  region            = var.region
  use_fips_endpoint = true
}

data "aws_partition" "current" {}

data "aws_caller_identity" "sandbox" {
  provider = aws.sandbox
}

data "aws_ssoadmin_instances" "this" {}

data "aws_identitystore_user" "assignee" {
  identity_store_id = data.aws_ssoadmin_instances.this.identity_store_ids[0]

  alternate_identifier {
    unique_attribute {
      attribute_path  = "UserName"
      attribute_value = var.sso_user_name
    }
  }
}

locals {
  partition  = data.aws_partition.current.partition
  account_id = data.aws_caller_identity.sandbox.account_id

  permission_set_name = "guardrails-proof"
  # A role under a protected prefix, for the probe that tries to change it.
  protected_role_name = "${var.protected_role_name_prefixes[0]}guardrails-probe-protected"
}

resource "terraform_data" "partition_check" {
  lifecycle {
    precondition {
      condition     = local.partition == "aws-us-gov"
      error_message = "proof/govcloud must run in aws-us-gov; use proof/ or proof/run2 for commercial AWS."
    }
  }
}

# --- Member account: boundary and test principals ---------------------------

module "boundary" {
  source = "../../modules/permission-boundary"

  providers = {
    aws = aws.sandbox
  }
}

# The role the probes run as (the exempt SSO admin). Trusting only it, not the
# account root, stops the bounded app-deployer and the Identity Center session
# from assuming the unbounded workload role while the stack exists.
data "aws_iam_session_context" "runner" {
  provider = aws.sandbox

  arn = data.aws_caller_identity.sandbox.arn
}

data "aws_iam_policy_document" "trust_runner" {
  statement {
    actions = ["sts:AssumeRole"]
    principals {
      type        = "AWS"
      identifiers = [data.aws_iam_session_context.runner.issuer_arn]
    }
  }
}

# Non-exempt administrator: what every workload principal looks like.
resource "aws_iam_role" "workload" {
  provider = aws.sandbox

  name                 = "guardrails-probe-workload"
  assume_role_policy   = data.aws_iam_policy_document.trust_runner.json
  max_session_duration = 3600
}

resource "aws_iam_role_policy_attachment" "workload_admin" {
  #checkov:skip=CKV_AWS_274:Proof-only principal; the SCPs are what is under test.
  provider = aws.sandbox

  role       = aws_iam_role.workload.name
  policy_arn = "arn:${local.partition}:iam::aws:policy/AdministratorAccess"
}

# Delegated principal: full admin identity policy, capped by the boundary.
resource "aws_iam_role" "app_deployer" {
  provider = aws.sandbox

  name                 = "app-deployer"
  path                 = "/workload/"
  assume_role_policy   = data.aws_iam_policy_document.trust_runner.json
  permissions_boundary = module.boundary.policy_arn
  max_session_duration = 3600
}

resource "aws_iam_role_policy_attachment" "app_deployer_admin" {
  #checkov:skip=CKV_AWS_274:Proof-only principal; the permissions boundary is what is under test.
  provider = aws.sandbox

  role       = aws_iam_role.app_deployer.name
  policy_arn = "arn:${local.partition}:iam::aws:policy/AdministratorAccess"
}

# No policies: it only has to exist under a protected prefix.
resource "aws_iam_role" "protected" {
  provider = aws.sandbox

  name                 = local.protected_role_name
  assume_role_policy   = data.aws_iam_policy_document.trust_runner.json
  max_session_duration = 3600
}

# --- Management account: SCPs on the member account -------------------------

# Everything the probes test is attached here, so the result does not depend on
# what the organization attaches to the root or the account's OU.
module "scp_region" {
  source = "../../modules/scp-baseline"

  target_ids                   = [local.account_id]
  name_prefix                  = "guardrails-proof"
  enabled_bundles              = var.phase == "baseline" ? null : ["core", "data-and-compute"]
  allowed_regions              = [var.region]
  exempt_principal_arns        = var.exempt_principal_arns
  protected_role_name_prefixes = var.protected_role_name_prefixes
  deny_ses_to_iam_users        = true

  deny_service_specific_credentials = true

  max_scps_per_target = 10
  # FullAWSAccess, plus the seven AI/ML SCPs below in the ai-ml phase: 10 in
  # all, the GovCloud limit.
  other_scps_per_target = var.phase == "baseline" ? 1 : 8

  depends_on = [
    aws_iam_role_policy_attachment.workload_admin,
    aws_iam_role_policy_attachment.app_deployer_admin,
    aws_iam_role.protected,
  ]
}

module "ai_ml" {
  source = "../../modules/ai-ml-guardrails"
  count  = var.phase == "ai-ml" ? 1 : 0

  target_ids  = [local.account_id]
  name_prefix = "ai-ml-proof"

  enable_deny_disable_bedrock_logging_and_guardrails = true
  enable_restrict_bedrock_foundation_models          = true
  # GovCloud has no inference profile for an Amazon model, so the profile
  # probes use an NVIDIA model.
  allowed_bedrock_model_patterns                    = ["amazon.titan*", "nvidia.nemotron-nano-9b*"]
  enable_deny_bedrock_long_term_credentials         = true
  enable_deny_bedrock_global_cross_region_inference = true
  enable_deny_sagemaker_default_bucket_outside_org  = true
  enable_lockdown_sagemaker_notebooks               = true
  enable_require_sagemaker_encryption               = true

  depends_on = [module.scp_region]
}

# --- Identity Center: one bounded permission set ----------------------------

module "identity_center" {
  source = "../../modules/identity-center"

  instance_arn = data.aws_ssoadmin_instances.this.arns[0]

  permission_sets = {
    (local.permission_set_name) = {
      description         = "Proof-only: administrator capped by the workload permissions boundary."
      managed_policy_arns = ["arn:${local.partition}:iam::aws:policy/AdministratorAccess"]
      # A read-only action, so a probe of it changes nothing if the deny
      # were missing.
      inline_policy = jsonencode({
        Version = "2012-10-17"
        Statement = [{
          Sid      = "ProofInlineDeny"
          Effect   = "Deny"
          Action   = "iam:GetAccountSummary"
          Resource = "*"
        }]
      })
      permissions_boundary = {
        customer_managed_policy = {
          name = module.boundary.policy_name
          path = module.boundary.policy_path
        }
      }
    }
  }

  account_assignments = [{
    permission_set = local.permission_set_name
    principal_type = "USER"
    principal_id   = data.aws_identitystore_user.assignee.user_id
    account_id     = local.account_id
  }]
}

# --- Outputs read by proof/probe.py and proof/run2/probe.py -----------------

output "sandbox_account_id" {
  value = local.account_id
}

output "workload_role_arn" {
  value = aws_iam_role.workload.arn
}

output "app_deployer_role_arn" {
  value = aws_iam_role.app_deployer.arn
}

output "protected_role_name" {
  value = aws_iam_role.protected.name
}

output "boundary_policy_arn" {
  value = module.boundary.policy_arn
}

output "identity_center_region" {
  value = var.region
}

output "instance_arn" {
  value = data.aws_ssoadmin_instances.this.arns[0]
}

output "permission_set_name" {
  value = local.permission_set_name
}

output "permission_set_arn" {
  value = module.identity_center.permission_set_arns[local.permission_set_name]
}

output "scp_ids" {
  value = merge(module.scp_region.policy_ids, module.ai_ml[*].policy_ids...)
}
