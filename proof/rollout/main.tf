# Live proof, rollout: one guardrail attached to a canary target only, with
# an exception that is limited to one role and one instance, carries its
# owner and reason, and ends at a time AWS enforces. See README.md and
# probe.py.
#
# The guardrail is deny_instance_protection_changes, which is not on at the
# organization root. The baseline SCPs are, and stay, above the canary.
#
# No account is moved between OUs: the organization's StackSets auto-deploy
# with retain_stacks_on_account_removal = false, so a move would delete
# stacks. The canary target is an OU that already holds only the canary
# account, or the account itself. Nothing is ever attached to the root.

terraform {
  required_version = ">= 1.9"

  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = ">= 6.0, < 7.0"
    }
  }
}

variable "management_profile" {
  description = "AWS CLI profile for the organization management account."
  type        = string
}

variable "canary_profile" {
  description = "AWS CLI profile for an administrator in the canary account. Must not be one of the organization's exempt roles."
  type        = string
}

variable "control_profile" {
  description = "AWS CLI profile for an administrator in the control account, a member account outside the canary target."
  type        = string
}

variable "management_account_id" {
  description = "Account ID the management profile must resolve to."
  type        = string

  validation {
    condition     = can(regex("^[0-9]{12}$", var.management_account_id))
    error_message = "management_account_id must be a 12-digit account ID."
  }
}

variable "canary_account_id" {
  description = "Account ID the canary profile must resolve to."
  type        = string

  # SCPs do not apply to the management account, so it cannot be the canary.
  validation {
    condition     = can(regex("^[0-9]{12}$", var.canary_account_id)) && var.canary_account_id != var.management_account_id
    error_message = "canary_account_id must be a 12-digit member account ID, not the management account."
  }
}

variable "control_account_id" {
  description = "Account ID the control profile must resolve to."
  type        = string

  validation {
    condition     = can(regex("^[0-9]{12}$", var.control_account_id)) && !contains([var.management_account_id, var.canary_account_id], var.control_account_id)
    error_message = "control_account_id must be a 12-digit member account ID other than the canary and the management account."
  }
}

variable "canary_target_id" {
  description = "Where the SCP is attached: an OU that holds only the canary account, or the canary account ID. Never the root."
  type        = string

  validation {
    condition     = can(regex("^(ou-[0-9a-z]{4,32}-[0-9a-z]{8,32}|[0-9]{12})$", var.canary_target_id))
    error_message = "canary_target_id must be an OU ID (ou-xxxx-xxxxxxxx) or a 12-digit account ID. A root ID is not accepted."
  }

  validation {
    condition     = startswith(var.canary_target_id, "ou-") || var.canary_target_id == var.canary_account_id
    error_message = "An account ID in canary_target_id must be canary_account_id."
  }
}

variable "canary_subnet_id" {
  description = "Subnet in the canary account, us-east-1, for the two probe instances. They get no public IP and no network access."
  type        = string
}

variable "control_subnet_id" {
  description = "Subnet in the control account, us-east-1, for the control instance."
  type        = string
}

variable "exception" {
  description = "Who owns the exception, why it exists, where it is tracked and when it ends (RFC 3339 UTC, at most 4 hours after the plan)."
  type = object({
    owner      = string
    reason     = string
    ticket     = string
    expires_at = string
  })

  validation {
    condition     = alltrue([for value in values(var.exception) : length(trimspace(value)) > 0])
    error_message = "exception needs an owner, a reason, a ticket or reference, and expires_at."
  }

  validation {
    condition     = can(regex("^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$", var.exception.expires_at)) && can(timeadd(var.exception.expires_at, "0s"))
    error_message = "exception.expires_at must be an RFC 3339 UTC timestamp to the second, ending in Z, such as 2026-12-01T18:00:00Z."
  }
}

provider "aws" {
  profile             = var.management_profile
  region              = "us-east-1"
  allowed_account_ids = [var.management_account_id]
}

provider "aws" {
  alias               = "canary"
  profile             = var.canary_profile
  region              = "us-east-1"
  allowed_account_ids = [var.canary_account_id]
}

provider "aws" {
  alias               = "control"
  profile             = var.control_profile
  region              = "us-east-1"
  allowed_account_ids = [var.control_account_id]
}

data "aws_partition" "current" {}

data "aws_caller_identity" "canary" {
  provider = aws.canary
}

# The role behind the canary administrator's session, which is the only
# principal that may assume the exception role.
data "aws_iam_session_context" "canary" {
  provider = aws.canary

  arn = data.aws_caller_identity.canary.arn
}

data "aws_organizations_organizational_unit_descendant_accounts" "canary" {
  count = startswith(var.canary_target_id, "ou-") ? 1 : 0

  parent_id = var.canary_target_id
}

# The same public AMI ID in every account of the region.
data "aws_ssm_parameter" "al2023" {
  provider = aws.canary

  name = "/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64"
}

data "aws_subnet" "canary" {
  provider = aws.canary

  id = var.canary_subnet_id
}

data "aws_subnet" "control" {
  provider = aws.control

  id = var.control_subnet_id
}

locals {
  partition = data.aws_partition.current.partition
  name      = "guardrails-rollout-proof"

  # Same settings as the organization-wide rollout.
  exempt_principal_arns = [
    "arn:${local.partition}:iam::*:role/security-breakglass",
    "arn:${local.partition}:iam::*:role/security-pipeline",
    "arn:${local.partition}:iam::*:role/ProwlerScan",
    "arn:${local.partition}:iam::*:role/stacksets-exec-*",
  ]
  protected_role_name_prefixes = ["OrganizationAccountAccessRole", "security-", "ProwlerScan", "stacksets-exec-"]

  # Tag values allow letters, digits, spaces and _ . : / = + - @, up to 256.
  exception_tags = {
    for key, value in merge(var.exception, { Name = local.name }) :
    key => substr(replace(trimspace(value), "/[^\\p{L}\\p{N} _.:/=+@-]/", "-"), 0, 256)
  }
}

# --- Canary account: the exception role ------------------------------------

data "aws_iam_policy_document" "exception_trust" {
  statement {
    actions = ["sts:AssumeRole"]
    principals {
      type        = "AWS"
      identifiers = [data.aws_iam_session_context.canary.issuer_arn]
    }
  }
}

# Not under a protected prefix on purpose: the baseline above the canary
# lets nobody in the account create a security-* role.
resource "aws_iam_role" "exception" {
  provider = aws.canary

  name                 = "rollout-exception"
  description          = "Proof-only: the one role the rollout proof exception covers."
  assume_role_policy   = data.aws_iam_policy_document.exception_trust.json
  max_session_duration = 3600
}

# Every instance, so that what stops the role on the other instance, and on
# the excepted one after expiry, is the SCP and not this policy.
resource "aws_iam_role_policy" "exception" {
  #checkov:skip=CKV_AWS_290:Proof-only; the SCP under test is what limits the role to one instance.
  #checkov:skip=CKV_AWS_355:Proof-only; the SCP under test is what limits the role to one instance.
  provider = aws.canary

  name = local.name
  role = aws_iam_role.exception.name
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect   = "Allow"
      Action   = ["ec2:ModifyInstanceAttribute", "ec2:DescribeInstances"]
      Resource = "*"
    }]
  })
}

# --- Instances: two in the canary, one in the control account ---------------
# probe.py only sends DryRun requests, so the instances never change. They
# have no public IP, no key pair and a security group without rules.

resource "aws_security_group" "canary" {
  provider = aws.canary

  name        = local.name
  description = "Rollout proof instances: no ingress, no egress"
  vpc_id      = data.aws_subnet.canary.vpc_id
}

resource "aws_security_group" "control" {
  provider = aws.control

  name        = local.name
  description = "Rollout proof instance: no ingress, no egress"
  vpc_id      = data.aws_subnet.control.vpc_id
}

resource "aws_instance" "canary" {
  #checkov:skip=CKV_AWS_126:Proof-only instance that lives a few hours; detailed monitoring adds nothing.
  #checkov:skip=CKV2_AWS_41:The instance calls no AWS API, so it has no instance profile.
  for_each = toset(["excepted", "other"])
  provider = aws.canary

  ami                         = data.aws_ssm_parameter.al2023.insecure_value
  instance_type               = "t3.nano"
  subnet_id                   = var.canary_subnet_id
  vpc_security_group_ids      = [aws_security_group.canary.id]
  associate_public_ip_address = false
  ebs_optimized               = true

  metadata_options {
    http_endpoint               = "enabled"
    http_tokens                 = "required"
    http_put_response_hop_limit = 1
  }

  root_block_device {
    encrypted = true
  }

  tags = {
    Name = "${local.name}-${each.key}"
  }
}

resource "aws_instance" "control" {
  #checkov:skip=CKV_AWS_126:Proof-only instance that lives a few hours; detailed monitoring adds nothing.
  #checkov:skip=CKV2_AWS_41:The instance calls no AWS API, so it has no instance profile.
  provider = aws.control

  ami                         = data.aws_ssm_parameter.al2023.insecure_value
  instance_type               = "t3.nano"
  subnet_id                   = var.control_subnet_id
  vpc_security_group_ids      = [aws_security_group.control.id]
  associate_public_ip_address = false
  ebs_optimized               = true

  metadata_options {
    http_endpoint               = "enabled"
    http_tokens                 = "required"
    http_put_response_hop_limit = 1
  }

  root_block_device {
    encrypted = true
  }

  tags = {
    Name = "${local.name}-control"
  }
}

# --- Management account: the SCP, on the canary target only -----------------

module "exception_scp" {
  source = "./exception-scp"

  partition                    = local.partition
  exempt_principal_arns        = local.exempt_principal_arns
  protected_role_name_prefixes = local.protected_role_name_prefixes
  exception_role_arn           = aws_iam_role.exception.arn
  excepted_instance_arn        = aws_instance.canary["excepted"].arn
  expires_at                   = var.exception.expires_at
}

resource "aws_organizations_policy" "rollout" {
  name        = "${local.name}-instance-protection"
  description = "Proof-only canary rollout of deny_instance_protection_changes with one expiring exception. Owner, reason and expiry are in the tags."
  type        = "SERVICE_CONTROL_POLICY"
  content     = module.exception_scp.json
  tags        = local.exception_tags

  lifecycle {
    # After expires_at this fails on purpose: the exception ends without
    # another plan or apply. Only the destroy plan is run after that.
    precondition {
      condition     = timecmp(var.exception.expires_at, plantimestamp()) > 0 && timecmp(var.exception.expires_at, timeadd(plantimestamp(), "4h")) <= 0
      error_message = "exception.expires_at must be after the plan time and at most 4 hours after it."
    }

    precondition {
      condition     = alltrue([for ou in data.aws_organizations_organizational_unit_descendant_accounts.canary : join(",", ou.accounts[*].id) == var.canary_account_id])
      error_message = "The OU in canary_target_id must hold the canary account and no other account, at any depth."
    }
  }
}

resource "aws_organizations_policy_attachment" "canary" {
  policy_id = aws_organizations_policy.rollout.id
  target_id = var.canary_target_id

  # Destroying an instance calls ModifyInstanceAttribute for both protection
  # attributes, which this SCP denies. The dependency detaches it first.
  depends_on = [aws_instance.canary]
}

output "partition" {
  description = "AWS partition of the proof."
  value       = local.partition
}

output "management_account_id" {
  description = "Account the management provider is pinned to."
  value       = var.management_account_id
}

output "canary_target_id" {
  description = "The one target the SCP is attached to; probe.py refuses to run if the SCP has any other."
  value       = aws_organizations_policy_attachment.canary.target_id
}

output "canary_account_id" {
  description = "Account the canary profile resolved to."
  value       = data.aws_caller_identity.canary.account_id
}

output "control_account_id" {
  description = "Account that holds the control instance."
  value       = var.control_account_id
}

output "expires_at" {
  description = "When the exception ends."
  value       = var.exception.expires_at
}

output "scp_id" {
  description = "ID of the proof SCP, for probe.py to read its content hash."
  value       = aws_organizations_policy.rollout.id

  depends_on = [aws_organizations_policy_attachment.canary]
}

output "exception_role_arn" {
  description = "The role the exception covers."
  value       = aws_iam_role.exception.arn

  depends_on = [aws_iam_role_policy.exception]
}

output "instance_ids" {
  description = "Probe instances by name: excepted, other (both canary) and control."
  value = {
    excepted = aws_instance.canary["excepted"].id
    other    = aws_instance.canary["other"].id
    control  = aws_instance.control.id
  }
}
