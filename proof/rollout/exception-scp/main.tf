# The SCP for the rollout proof, as a pure function of its inputs: no
# provider, so tests/test_rollout_exception.py can plan this directory
# offline and evaluate the exact JSON that ../main.tf attaches.
#
# Statements, in order:
#   1-3  the three deny_instance_protection_changes statements as
#        modules/policies renders them, with the exception role added to the
#        roles they skip;
#   4-6  the same three for the exception role only, on every instance but
#        the excepted one (NotResource);
#   7-9  the same three for the exception role only, on every instance, from
#        expires_at onwards (aws:CurrentTime).
# AWS ANDs the operators of one Condition, so 4-9 apply to the exception
# role alone, and nobody edits the SCP when the exception ends.

terraform {
  required_version = ">= 1.9"
}

variable "partition" {
  description = "AWS partition the policy is rendered for."
  type        = string
}

variable "exempt_principal_arns" {
  description = "The organization's exempt role ARN patterns, as in the organization-wide rollout."
  type        = list(string)
}

variable "protected_role_name_prefixes" {
  description = "The organization's protected role name prefixes."
  type        = list(string)
}

variable "exception_role_arn" {
  description = "The one role the exception covers. An exact ARN: no wildcards, no path."
  type        = string

  validation {
    condition     = can(regex("^arn:aws(-us-gov|-cn)?:iam::[0-9]{12}:role/[A-Za-z0-9+=,.@_-]+$", var.exception_role_arn))
    error_message = "exception_role_arn must be one exact IAM role ARN with a 12-digit account ID and no wildcard."
  }
}

variable "excepted_instance_arn" {
  description = "The one instance the exception covers. An exact ARN."
  type        = string

  validation {
    condition     = can(regex("^arn:aws(-us-gov|-cn)?:ec2:[a-z0-9-]+:[0-9]{12}:instance/i-[0-9a-f]+$", var.excepted_instance_arn))
    error_message = "excepted_instance_arn must be one exact EC2 instance ARN with no wildcard."
  }
}

variable "expires_at" {
  description = "When the exception ends, RFC 3339 in UTC, such as 2026-12-01T18:00:00Z."
  type        = string

  validation {
    condition     = can(regex("^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$", var.expires_at)) && can(timeadd(var.expires_at, "0s"))
    error_message = "expires_at must be an RFC 3339 UTC timestamp to the second, ending in Z."
  }
}

module "policies" {
  source = "../../../modules/policies"

  partition             = var.partition
  exempt_principal_arns = var.exempt_principal_arns
  # Only the exception SCP is used; the region bundle is not rendered.
  enable_region_restriction = false

  # The module only accepts an exempt role under a protected prefix, because
  # anyone who can create a role with an exempt name inherits the exemption.
  # Here that is the point of the proof: the canary administrator creates the
  # role, and statements 4-9 are what bound it. None of the bundles that use
  # these prefixes is attached.
  protected_role_name_prefixes = concat(var.protected_role_name_prefixes, [element(split(":role/", var.exception_role_arn), 1)])

  deny_instance_protection_changes          = true
  instance_protection_exempt_principal_arns = [var.exception_role_arn]
}

locals {
  base_sids = [
    "DenyInstanceDisableApiTerminationChange",
    "DenyInstanceDisableApiStopChange",
    "DenyInstanceProtectionAttributeChange",
  ]
  # Only the Sid changes: the baseline bundle renders the same Sids when the
  # guardrail is on, and probe.py tells the proof SCP from any other policy
  # by the Sids in the decoded denial.
  base = [
    for statement in jsondecode(module.policies.scp_policies["data-and-compute"]).Statement :
    merge(statement, { Sid = "RolloutProof${statement.Sid}" }) if contains(local.base_sids, statement.Sid)
  ]

  exception_role_only = { ArnLike = { "aws:PrincipalArn" = var.exception_role_arn } }

  # A protection change names the instance alone. Other ModifyInstanceAttribute
  # resource types (security group, volume) belong to other attributes, which
  # the attribute conditions exclude.
  off_target = [
    for statement in local.base : {
      Sid         = "${statement.Sid}ExceptionOffTarget"
      Effect      = "Deny"
      Action      = statement.Action
      NotResource = var.excepted_instance_arn
      Condition = merge(
        { for operator, keys in statement.Condition : operator => keys if operator != "ArnNotLike" },
        local.exception_role_only,
      )
    }
  ]

  expired = [
    for statement in local.base : {
      Sid      = "${statement.Sid}ExceptionExpired"
      Effect   = "Deny"
      Action   = statement.Action
      Resource = statement.Resource
      Condition = merge(
        { for operator, keys in statement.Condition : operator => keys if operator != "ArnNotLike" },
        local.exception_role_only,
        { DateGreaterThanEquals = { "aws:CurrentTime" = var.expires_at } },
      )
    }
  ]

  json = jsonencode({
    Version   = "2012-10-17"
    Statement = concat(local.base, local.off_target, local.expired)
  })
}

output "json" {
  description = "Minified SCP JSON."
  value       = local.json

  precondition {
    condition     = length(local.base) == length(local.base_sids)
    error_message = "modules/policies no longer renders the three instance protection statements under the Sids this proof derives from."
  }

  # The pre-May-2026 SCP size limit, which the bundles also keep to.
  precondition {
    condition     = length(local.json) <= 5120
    error_message = "The rollout proof SCP is over 5,120 characters."
  }
}
