variable "name_prefix" {
  type        = string
  description = "Prefix used when naming each SCP in Organizations."
  default     = "ai-ml-guardrail"
}

variable "target_ids" {
  type        = list(string)
  description = "OU IDs, account IDs, and/or the org root ID to attach every enabled policy to."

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

variable "enable_deny_disable_bedrock_logging_and_guardrails" {
  type        = bool
  description = "Deny disabling Bedrock model invocation logging or deleting Bedrock Guardrails."
  default     = true
}

variable "protected_role_name_prefixes" {
  type        = list(string)
  description = <<-EOT
    Role name prefixes that account admins cannot create, re-trust or change,
    because the scp-baseline core bundle protects them (its
    protected_role_name_prefixes). Every role this module exempts must fall
    under one of them: an exemption for an unprotected role passes to any
    account admin who re-trusts that role. Keep it in step with scp-baseline.
  EOT
  default     = ["security-"]

  validation {
    condition     = length(var.protected_role_name_prefixes) > 0 && alltrue([for p in var.protected_role_name_prefixes : length(trimspace(p)) > 0])
    error_message = "protected_role_name_prefixes needs at least one entry, and entries cannot be empty."
  }

  validation {
    # The exemption lists only require a name that starts with one of these
    # prefixes, so a wildcard-only prefix would let role/* through.
    condition     = alltrue([for p in var.protected_role_name_prefixes : !can(regex("^[*?/]+$", p))])
    error_message = "protected_role_name_prefixes entries cannot be only wildcards; an exemption for role/* would then be accepted and exempt every role."
  }
}

variable "bedrock_logging_admin_role_arns" {
  type        = list(string)
  description = <<-EOT
    Role ARN patterns allowed to call bedrock:PutModelInvocationLoggingConfiguration.
    The logging SCP denies that call to everyone else, so logging can't be
    redirected or switched to fewer delivery types. The default allows only
    roles under the protected security- prefix, which covers the
    bedrock-logging-enforcement Lambda role
    (security-bedrock-logging-enforcement-logging-role with the default
    name_prefix); give whatever sets logging up a security- name too.
    Every role name must start with one of protected_role_name_prefixes.
    Wildcards allowed, but not a name made only of wildcards.
    An empty list adds no deny at all: any principal with IAM permission
    for the call can then point logging elsewhere or turn delivery types
    off until the enforcement Lambda's next run puts it back.
  EOT
  default     = ["arn:*:iam::*:role/security-*"]

  validation {
    condition     = alltrue([for arn in var.bedrock_logging_admin_role_arns : can(regex("^arn:[^:]+:iam::[^:]+:role/", arn))])
    error_message = "Each entry must be an IAM role ARN pattern (arn:<partition>:iam::<account>:role/<name>)."
  }

  validation {
    # A name that starts with a wildcard (role/*, role/*-*, role/?*) would
    # exempt nearly every role and turn the deny into a no-op. Only the part
    # after role/ is checked: partition and account are often "*".
    condition = alltrue([
      for arn in var.bedrock_logging_admin_role_arns :
      !can(regex(":role/.*[*?]", arn)) || can(regex(":role/[^*?/]{3}", arn))
    ])
    error_message = "Each entry must name specific roles: an exact name (role/ci), or a pattern whose role name (or path) starts with at least 3 characters that are not wildcards, such as arn:*:iam::*:role/security-bedrock-logging-*."
  }

  # The exemption matches roles by name, so an account admin who can create
  # or re-trust a role with that name inherits it. Only names under a
  # protected prefix are safe (same rule as the policies module).
  validation {
    condition = alltrue([
      for arn in var.bedrock_logging_admin_role_arns : anytrue([
        for prefix in var.protected_role_name_prefixes :
        startswith(element(split(":role/", arn), 1), prefix)
      ])
    ])
    error_message = "Every role name in bedrock_logging_admin_role_arns must start with one of protected_role_name_prefixes (security- by default), or an account admin could re-trust that role and inherit the exemption."
  }
}

variable "enable_restrict_bedrock_foundation_models" {
  type        = bool
  description = <<-EOT
    Restrict bedrock:InvokeModel* (InvokeModel, InvokeModelWithResponseStream,
    the bidirectional stream, and Converse/ConverseStream, which authorize
    as InvokeModel*) to an allow-listed set of foundation models. Batch
    inference (CreateModelInvocationJob) is not restricted, and the
    bedrock-mantle endpoint is restricted only when
    allowed_bedrock_mantle_model_patterns is set. Off by default -
    review allowed_bedrock_model_patterns before enabling, or every model
    invocation in the account will be denied.
  EOT
  default     = false
}

variable "allowed_bedrock_model_patterns" {
  type        = list(string)
  description = "Foundation-model ID patterns permitted when enable_restrict_bedrock_foundation_models is true (matched against arn:*:bedrock:*::foundation-model/<pattern>)."
  default     = ["anthropic.claude*", "amazon.titan*"]
}

variable "allowed_bedrock_mantle_model_patterns" {
  type        = list(string)
  description = <<-EOT
    Model ID patterns permitted on the bedrock-mantle endpoint when
    enable_restrict_bedrock_foundation_models is true (matched against
    bedrock-mantle:Model). IDs there can differ from bedrock-runtime's:
    anthropic.claude-haiku-4-5, not anthropic.claude-haiku-4-5-20251001-v1:0.
    The default, null, leaves that endpoint unrestricted, so a model off
    allowed_bedrock_model_patterns can still be called there. An empty list
    denies every model on it.
  EOT
  default     = null
}

variable "enable_deny_bedrock_long_term_credentials" {
  type        = bool
  description = <<-EOT
    Deny Bedrock model discovery, model access and invocation to IAM users
    and to the sts:GetFederationToken sessions their keys can mint, so a
    leaked access key or Bedrock API key can't be used for LLMjacking.
    Off by default - first confirm in CloudTrail that no workload calls
    Bedrock as an IAM user (userIdentity.type = "IAMUser"), or list the
    ones that must keep working in bedrock_iam_user_exempt_principal_arns.
  EOT
  default     = false
}

variable "bedrock_iam_user_exempt_principal_arns" {
  type        = list(string)
  description = "IAM user ARN patterns still allowed to call Bedrock when enable_deny_bedrock_long_term_credentials is true (e.g. a legacy integration being migrated to a role). Wildcards allowed, but not a name made only of wildcards; keep it short and dated. The exemption covers the user's own keys only: sessions an exempt user mints with sts:GetFederationToken (arn:<partition>:sts::<account>:federated-user/<name>) stay denied."
  default     = []

  validation {
    condition     = alltrue([for arn in var.bedrock_iam_user_exempt_principal_arns : can(regex("^arn:[^:]+:iam::[^:]+:user/", arn))])
    error_message = "Each exemption must be an IAM user ARN pattern (arn:<partition>:iam::<account>:user/<name>)."
  }

  validation {
    # A name that starts with a wildcard (user/*, user/*-*, user/?*) would
    # exempt nearly every IAM user and turn the deny into a no-op. Only the
    # part after user/ is checked: partition and account are often "*".
    condition = alltrue([
      for arn in var.bedrock_iam_user_exempt_principal_arns :
      !can(regex(":user/.*[*?]", arn)) || can(regex(":user/[^*?/]{3}", arn))
    ])
    error_message = "Each exemption must name specific IAM users: an exact name (user/bi), or a pattern whose user name (or path) starts with at least 3 characters that are not wildcards, such as arn:*:iam::*:user/legacy-bedrock-*."
  }
}

variable "enable_deny_bedrock_global_cross_region_inference" {
  type        = bool
  description = <<-EOT
    Deny Bedrock inference through global cross-Region inference profiles
    (global.* model IDs), which route requests to any supported commercial
    Region worldwide. Geographic profiles (us.*) and in-Region calls keep
    working. Off by default - first search CloudTrail for Bedrock calls
    whose model ID starts with "global."; those workloads are denied once
    it's on.
  EOT
  default     = false
}

variable "enable_deny_sagemaker_default_bucket_outside_org" {
  type        = bool
  description = <<-EOT
    Deny reading and writing objects in buckets named like the SageMaker
    SDK default bucket (sagemaker-<region>-<account-id>) when the bucket is
    owned outside this organization, so a pre-created look-alike bucket
    can't capture or swap training code. Off by default - first confirm in
    CloudTrail (S3 data events) that no workload uses a default bucket that
    belongs to an account outside the organization, and create
    sagemaker-<region>-<account-id> in each account (see README).
  EOT
  default     = false
}

variable "enable_lockdown_sagemaker_notebooks" {
  type        = bool
  description = "Deny SageMaker notebook instances with direct internet access, root access, or no VPC, and notebook lifecycle configuration writes outside sagemaker_lifecycle_config_admin_role_arns."
  default     = true
}

variable "sagemaker_lifecycle_config_admin_role_arns" {
  type        = list(string)
  description = <<-EOT
    Role ARN patterns still allowed to create or update SageMaker notebook
    instance lifecycle configurations when enable_lockdown_sagemaker_notebooks
    is true. A lifecycle script runs as root on every notebook that uses it,
    whatever RootAccess says, so writing one gets around the root-access
    deny. Every role name must start with one of protected_role_name_prefixes.
    An empty list adds no deny.
  EOT
  default     = ["arn:*:iam::*:role/security-*"]

  validation {
    condition     = alltrue([for arn in var.sagemaker_lifecycle_config_admin_role_arns : can(regex("^arn:[^:]+:iam::[^:]+:role/", arn))])
    error_message = "Each entry must be an IAM role ARN pattern (arn:<partition>:iam::<account>:role/<name>)."
  }

  validation {
    condition = alltrue([
      for arn in var.sagemaker_lifecycle_config_admin_role_arns : anytrue([
        for prefix in var.protected_role_name_prefixes :
        startswith(element(split(":role/", arn), 1), prefix)
      ])
    ])
    error_message = "Every role name in sagemaker_lifecycle_config_admin_role_arns must start with one of protected_role_name_prefixes (security- by default), or an account admin could re-trust that role and inherit the exemption."
  }
}

variable "enable_require_sagemaker_encryption" {
  type        = bool
  description = "Deny SageMaker notebook instances and training, tuning, processing, transform and Autopilot jobs that don't specify a KMS key."
  default     = true
}
