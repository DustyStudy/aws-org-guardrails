# Plan-time tests for the AI/ML SCPs. The AWS provider is mocked, so no
# credentials or organization are needed. The assertions decode the policy
# JSON that Terraform renders and check the statements themselves.

mock_provider "aws" {}

variables {
  target_ids = ["ou-abcd-11111111", "ou-abcd-22222222"]
}

run "defaults_create_three_policies" {
  command = plan

  assert {
    condition = toset(keys(aws_organizations_policy.this)) == toset([
      "deny-disable-bedrock-logging-and-guardrails",
      "lockdown-sagemaker-notebooks",
      "require-sagemaker-encryption",
    ])
    error_message = "The defaults must create the logging, notebook and encryption SCPs, and leave the model allow-list off."
  }

  assert {
    condition     = alltrue([for p in aws_organizations_policy.this : p.type == "SERVICE_CONTROL_POLICY"])
    error_message = "Every policy must be a service control policy."
  }

  assert {
    condition     = aws_organizations_policy.this["lockdown-sagemaker-notebooks"].name == "ai-ml-guardrail-lockdown-sagemaker-notebooks"
    error_message = "Policy names must use name_prefix."
  }
}

run "every_policy_attaches_to_every_target" {
  command = plan

  assert {
    condition     = length(aws_organizations_policy_attachment.this) == 6
    error_message = "3 enabled policies x 2 targets must give 6 attachments."
  }

  assert {
    condition = toset([for a in aws_organizations_policy_attachment.this : a.target_id]) == toset([
      "ou-abcd-11111111",
      "ou-abcd-22222222",
    ])
    error_message = "Attachments must cover every target and nothing else."
  }
}

run "requires_a_target" {
  command = plan

  variables {
    target_ids = []
  }

  expect_failures = [var.target_ids]
}

run "rejects_malformed_target_ids" {
  command = plan

  variables {
    target_ids = ["prod-ou"]
  }

  expect_failures = [var.target_ids]
}

run "logging_and_guardrail_deletion_are_denied" {
  command = plan

  assert {
    condition = toset(flatten([
      for s in jsondecode(aws_organizations_policy.this["deny-disable-bedrock-logging-and-guardrails"].content).Statement :
      s.Action if s.Effect == "Deny"
      ])) == toset([
      "bedrock:DeleteModelInvocationLoggingConfiguration",
      "bedrock:DeleteGuardrail",
      "bedrock:PutModelInvocationLoggingConfiguration",
    ])
    error_message = "The SCP must deny deleting Bedrock invocation logging and Bedrock Guardrails, and reconfiguring logging."
  }
}

run "logging_reconfigure_is_denied_outside_security_roles_by_default" {
  command = plan

  assert {
    condition = one([
      for s in jsondecode(aws_organizations_policy.this["deny-disable-bedrock-logging-and-guardrails"].content).Statement :
      s.Condition.ArnNotLike["aws:PrincipalArn"] if s.Sid == "DenyReconfigureBedrockInvocationLogging"
    ]) == ["arn:*:iam::*:role/security-*"]
    error_message = "By default only roles under the protected security- prefix may reconfigure Bedrock logging."
  }
}

run "logging_reconfigure_deny_can_be_turned_off" {
  command = plan

  variables {
    bedrock_logging_admin_role_arns = []
  }

  assert {
    condition = !contains([
      for s in jsondecode(aws_organizations_policy.this["deny-disable-bedrock-logging-and-guardrails"].content).Statement : s.Sid
    ], "DenyReconfigureBedrockInvocationLogging")
    error_message = "With no admin roles listed, Put must not be denied, or the enforcement Lambda can't restore logging."
  }
}

run "logging_reconfigure_denied_outside_admin_roles" {
  command = plan

  variables {
    bedrock_logging_admin_role_arns = ["arn:*:iam::*:role/security-bedrock-logging-enforcement-logging-role"]
  }

  assert {
    condition = one([
      for s in jsondecode(aws_organizations_policy.this["deny-disable-bedrock-logging-and-guardrails"].content).Statement :
      s if s.Sid == "DenyReconfigureBedrockInvocationLogging"
      ]) == {
      Sid       = "DenyReconfigureBedrockInvocationLogging"
      Effect    = "Deny"
      Action    = "bedrock:PutModelInvocationLoggingConfiguration"
      Resource  = "*"
      Condition = { ArnNotLike = { "aws:PrincipalArn" = ["arn:*:iam::*:role/security-bedrock-logging-enforcement-logging-role"] } }
    }
    error_message = "Put must be denied to every principal except the listed admin roles."
  }
}

run "logging_admin_must_be_a_role" {
  command = plan

  variables {
    bedrock_logging_admin_role_arns = ["arn:aws:iam::*:user/someone"]
  }

  expect_failures = [var.bedrock_logging_admin_role_arns]
}

run "logging_admin_cannot_be_every_role" {
  command = plan

  variables {
    bedrock_logging_admin_role_arns = ["arn:*:iam::*:role/*"]
  }

  expect_failures = [var.bedrock_logging_admin_role_arns]
}

run "logging_admin_cannot_start_with_a_wildcard" {
  command = plan

  variables {
    # Matches nearly every role: any name with a hyphen in it.
    bedrock_logging_admin_role_arns = ["arn:*:iam::*:role/*-*"]
  }

  expect_failures = [var.bedrock_logging_admin_role_arns]
}

run "logging_admin_accepts_short_exact_names" {
  command = plan

  variables {
    # No wildcard in the name: each matches exactly one role.
    bedrock_logging_admin_role_arns = ["arn:*:iam::*:role/security-ci"]
  }

  assert {
    condition     = strcontains(aws_organizations_policy.this["deny-disable-bedrock-logging-and-guardrails"].content, "role/security-ci")
    error_message = "Exact role names without wildcards should be accepted and rendered."
  }
}

# An account admin can re-trust a role outside the protected prefixes and
# inherit its exemption.
run "logging_admin_must_be_under_a_protected_prefix" {
  command = plan

  variables {
    bedrock_logging_admin_role_arns = ["arn:*:iam::*:role/bedrock-logging-enforcement-bedrock-logging-role"]
  }

  expect_failures = [var.bedrock_logging_admin_role_arns]
}

run "logging_admin_under_a_path_is_not_protected" {
  command = plan

  variables {
    # scp-baseline protects role/security-*, not role/ml/security-*.
    bedrock_logging_admin_role_arns = ["arn:*:iam::*:role/ml/security-bedrock-admin"]
  }

  expect_failures = [var.bedrock_logging_admin_role_arns]
}

run "protected_prefixes_cannot_be_only_wildcards" {
  command = plan

  variables {
    protected_role_name_prefixes    = ["*"]
    bedrock_logging_admin_role_arns = []
  }

  expect_failures = [var.protected_role_name_prefixes]
}

run "lifecycle_config_admin_must_be_under_a_protected_prefix" {
  command = plan

  variables {
    sagemaker_lifecycle_config_admin_role_arns = ["arn:*:iam::*:role/data-science-admin"]
  }

  expect_failures = [var.sagemaker_lifecycle_config_admin_role_arns]
}

run "lifecycle_config_writes_are_limited_to_security_roles" {
  command = plan

  assert {
    condition = one([
      for s in jsondecode(aws_organizations_policy.this["lockdown-sagemaker-notebooks"].content).Statement :
      s if s.Sid == "DenySageMakerLifecycleConfigChanges"
      ]) == {
      Sid       = "DenySageMakerLifecycleConfigChanges"
      Effect    = "Deny"
      Action    = ["sagemaker:CreateNotebookInstanceLifecycleConfig", "sagemaker:UpdateNotebookInstanceLifecycleConfig"]
      Resource  = "*"
      Condition = { ArnNotLike = { "aws:PrincipalArn" = ["arn:*:iam::*:role/security-*"] } }
    }
    error_message = "Lifecycle scripts run as root, so only security- roles may write them."
  }
}

run "logging_admin_needs_three_literal_characters" {
  command = plan

  variables {
    bedrock_logging_admin_role_arns = ["arn:*:iam::*:role/se*"]
  }

  expect_failures = [var.bedrock_logging_admin_role_arns]
}

run "notebooks_need_vpc_no_internet_no_root" {
  command = plan

  assert {
    condition = toset([
      for s in jsondecode(aws_organizations_policy.this["lockdown-sagemaker-notebooks"].content).Statement : s.Sid
      ]) == toset([
      "DenySageMakerDirectInternetAccess",
      "DenySageMakerRootAccess",
      "DenySageMakerRootAccessOnUpdate",
      "DenySageMakerNotebookWithoutVPC",
      "DenySageMakerLifecycleConfigChanges",
    ])
    error_message = "The notebook SCP must deny direct internet access, root access, notebooks outside a VPC and lifecycle config writes."
  }

  assert {
    condition = alltrue([
      for s in jsondecode(aws_organizations_policy.this["lockdown-sagemaker-notebooks"].content).Statement :
      s.Condition == { StringNotEquals = { (s.Sid == "DenySageMakerRootAccess" ? "sagemaker:RootAccess" : "sagemaker:DirectInternetAccess") = "Disabled" } }
      if contains(["DenySageMakerDirectInternetAccess", "DenySageMakerRootAccess"], s.Sid)
    ])
    error_message = "Both settings default to Enabled when omitted, so Create must deny anything but an explicit Disabled."
  }

  assert {
    condition = one([
      for s in jsondecode(aws_organizations_policy.this["lockdown-sagemaker-notebooks"].content).Statement :
      s.Condition if s.Sid == "DenySageMakerNotebookWithoutVPC"
    ]) == { Null = { "sagemaker:VpcSubnets" = "true" } }
    error_message = "A notebook created with no VPC subnets must be denied."
  }
}

run "sagemaker_requires_kms_keys" {
  command = plan

  assert {
    condition = toset(flatten([
      for s in jsondecode(aws_organizations_policy.this["require-sagemaker-encryption"].content).Statement :
      keys(s.Condition.Null)
      ])) == toset([
      "sagemaker:VolumeKmsKey",
      "sagemaker:VolumeKmsKeyArn",
      "sagemaker:OutputKmsKey",
      "sagemaker:OutputKmsKeyArn",
    ])
    error_message = "Notebooks and training jobs without a volume or output KMS key must be denied."
  }
}

run "model_allow_list_keeps_inference_profiles" {
  command = plan

  variables {
    enable_restrict_bedrock_foundation_models = true
    allowed_bedrock_model_patterns            = ["anthropic.claude*"]
  }

  assert {
    condition = toset(jsondecode(aws_organizations_policy.this["restrict-bedrock-foundation-models"].content).Statement[0].NotResource) == toset([
      "arn:*:bedrock:*::foundation-model/anthropic.claude*",
      "arn:*:bedrock:*:*:inference-profile/*",
      "arn:*:bedrock:*:*:application-inference-profile/*",
    ])
    error_message = "Only the allowed models and inference profiles may be exempt from the deny."
  }

  assert {
    condition     = jsondecode(aws_organizations_policy.this["restrict-bedrock-foundation-models"].content).Statement[0].Action == "bedrock:InvokeModel*"
    error_message = "The allow-list must cover every InvokeModel* action, including the bidirectional stream, not only InvokeModel and InvokeModelWithResponseStream."
  }

  assert {
    condition     = length(aws_organizations_policy_attachment.this) == 8
    error_message = "4 enabled policies x 2 targets must give 8 attachments."
  }
}

run "mantle_allow_list_is_opt_in" {
  command = plan

  variables {
    enable_restrict_bedrock_foundation_models = true
  }

  assert {
    condition     = !strcontains(aws_organizations_policy.this["restrict-bedrock-foundation-models"].content, "bedrock-mantle")
    error_message = "Without allowed_bedrock_mantle_model_patterns the policy must not touch bedrock-mantle: it would break teams already using that endpoint."
  }
}

run "mantle_allow_list_denies_other_models" {
  command = plan

  variables {
    enable_restrict_bedrock_foundation_models = true
    allowed_bedrock_mantle_model_patterns     = ["openai.gpt-oss-*"]
  }

  assert {
    condition = jsondecode(aws_organizations_policy.this["restrict-bedrock-foundation-models"].content).Statement[1] == {
      Sid       = "DenyDisallowedMantleModels"
      Effect    = "Deny"
      Action    = ["bedrock-mantle:CreateInference", "bedrock-mantle:CountTokens", "bedrock-mantle:CreateFineTuningJob"]
      Resource  = "*"
      Condition = { StringNotLike = { "bedrock-mantle:Model" = ["openai.gpt-oss-*"] } }
    }
    error_message = "Every bedrock-mantle action that takes a model must be denied unless bedrock-mantle:Model is on its own allow-list."
  }
}

run "mantle_empty_allow_list_denies_every_model" {
  command = plan

  variables {
    enable_restrict_bedrock_foundation_models = true
    allowed_bedrock_mantle_model_patterns     = []
  }

  assert {
    condition = jsondecode(aws_organizations_policy.this["restrict-bedrock-foundation-models"].content).Statement[1] == {
      Sid      = "DenyDisallowedMantleModels"
      Effect   = "Deny"
      Action   = ["bedrock-mantle:CreateInference", "bedrock-mantle:CountTokens", "bedrock-mantle:CreateFineTuningJob"]
      Resource = "*"
    }
    error_message = "An empty list must deny every model on bedrock-mantle, with no condition."
  }
}

run "bedrock_denied_to_iam_users_only" {
  command = plan

  variables {
    enable_deny_bedrock_long_term_credentials = true
  }

  assert {
    condition = jsondecode(aws_organizations_policy.this["deny-bedrock-long-term-credentials"].content).Statement[0].Condition == {
      StringEquals = { "aws:PrincipalType" = ["User", "FederatedUser"] }
    }
    error_message = "With no exemptions, the deny must key only on aws:PrincipalType User and FederatedUser (an IAM user's sts:GetFederationToken session), so roles and Identity Center or SAML sessions (AssumedRole) are untouched."
  }

  assert {
    condition = alltrue([
      for a in ["bedrock:InvokeModel*", "bedrock:CallWithBearerToken", "bedrock:ListFoundationModel*", "bedrock:PutFoundationModelEntitlement", "bedrock-mantle:*"] :
      contains(jsondecode(aws_organizations_policy.this["deny-bedrock-long-term-credentials"].content).Statement[0].Action, a)
    ])
    error_message = "Invocation, Bedrock API keys, model discovery, model enablement and the bedrock-mantle endpoint must all be denied to IAM users."
  }

  assert {
    condition     = length(aws_organizations_policy_attachment.this) == 8
    error_message = "4 enabled policies x 2 targets must give 8 attachments."
  }
}

run "bedrock_iam_user_exemptions_render" {
  command = plan

  variables {
    enable_deny_bedrock_long_term_credentials = true
    bedrock_iam_user_exempt_principal_arns    = ["arn:aws:iam::*:user/legacy-bedrock-*"]
  }

  assert {
    condition = jsondecode(aws_organizations_policy.this["deny-bedrock-long-term-credentials"].content).Statement[0].Condition.ArnNotLike == {
      "aws:PrincipalArn" = ["arn:aws:iam::*:user/legacy-bedrock-*"]
    }
    error_message = "Exempt IAM users must be carved out with ArnNotLike on aws:PrincipalArn."
  }
}

run "bedrock_exemption_must_be_an_iam_user" {
  command = plan

  variables {
    enable_deny_bedrock_long_term_credentials = true
    bedrock_iam_user_exempt_principal_arns    = ["arn:aws:iam::*:role/anything"]
  }

  expect_failures = [var.bedrock_iam_user_exempt_principal_arns]
}

run "bedrock_exemption_cannot_be_every_iam_user" {
  command = plan

  variables {
    enable_deny_bedrock_long_term_credentials = true
    bedrock_iam_user_exempt_principal_arns    = ["arn:*:iam::*:user/*"]
  }

  expect_failures = [var.bedrock_iam_user_exempt_principal_arns]
}

run "bedrock_exemption_cannot_start_with_a_wildcard" {
  command = plan

  variables {
    enable_deny_bedrock_long_term_credentials = true
    bedrock_iam_user_exempt_principal_arns    = ["arn:aws:iam::*:user/*-*"]
  }

  expect_failures = [var.bedrock_iam_user_exempt_principal_arns]
}

run "bedrock_exemption_accepts_short_exact_names" {
  command = plan

  variables {
    enable_deny_bedrock_long_term_credentials = true
    bedrock_iam_user_exempt_principal_arns    = ["arn:*:iam::*:user/bi"]
  }

  assert {
    condition     = strcontains(aws_organizations_policy.this["deny-bedrock-long-term-credentials"].content, "user/bi")
    error_message = "An exact IAM user name without wildcards should be accepted and rendered."
  }
}

run "bedrock_exemption_needs_three_literal_characters" {
  command = plan

  variables {
    enable_deny_bedrock_long_term_credentials = true
    bedrock_iam_user_exempt_principal_arns    = ["arn:*:iam::*:user/a?c-*"]
  }

  expect_failures = [var.bedrock_iam_user_exempt_principal_arns]
}

run "sagemaker_default_bucket_denied_outside_org" {
  command = plan

  variables {
    enable_deny_sagemaker_default_bucket_outside_org = true
  }

  assert {
    condition = jsondecode(aws_organizations_policy.this["deny-sagemaker-default-bucket-outside-org"].content).Statement[0].Condition == {
      StringNotEquals = { "aws:ResourceOrgID" = "$${aws:PrincipalOrgID}" }
    }
    error_message = "The deny must apply only to buckets whose owner is outside the caller's organization."
  }

  assert {
    condition = toset(jsondecode(aws_organizations_policy.this["deny-sagemaker-default-bucket-outside-org"].content).Statement[0].Resource) == toset([
      "arn:*:s3:::sagemaker-*-?-????????????",
      "arn:*:s3:::sagemaker-*-?-????????????/*",
    ])
    error_message = "Only the sagemaker-<region>-<account-id> name shape and its objects may be in scope."
  }

  assert {
    condition     = length(aws_organizations_policy_attachment.this) == 8
    error_message = "4 enabled policies x 2 targets must give 8 attachments."
  }
}

run "bedrock_global_inference_denied_only_for_global_profiles" {
  command = plan

  variables {
    enable_deny_bedrock_global_cross_region_inference = true
  }

  assert {
    condition = jsondecode(aws_organizations_policy.this["deny-bedrock-global-cross-region-inference"].content).Statement[0].Condition == {
      StringEquals = { "aws:RequestedRegion" = "unspecified" }
      ArnLike      = { "bedrock:InferenceProfileArn" = "arn:*:bedrock:*:*:inference-profile/global.*" }
    }
    error_message = "The deny must match only Region-agnostic calls made through a global.* inference profile."
  }

  assert {
    condition     = length(aws_organizations_policy_attachment.this) == 8
    error_message = "4 enabled policies x 2 targets must give 8 attachments."
  }
}

run "bedrock_global_inference_deny_is_opt_in" {
  command = plan

  assert {
    condition     = !contains(keys(aws_organizations_policy.this), "deny-bedrock-global-cross-region-inference")
    error_message = "The global cross-Region inference deny must be off by default: it breaks workloads already using global.* model IDs."
  }
}

run "disabled_policies_are_not_created" {
  command = plan

  variables {
    enable_deny_disable_bedrock_logging_and_guardrails = false
    enable_lockdown_sagemaker_notebooks                = false
    enable_require_sagemaker_encryption                = false
  }

  assert {
    condition     = length(aws_organizations_policy.this) == 0 && length(aws_organizations_policy_attachment.this) == 0
    error_message = "Turning every policy off must create no policies and no attachments."
  }
}

# The standalone JSON in policies/ai-ml-guardrails/ is for use without
# Terraform. It must not drift from what the module renders.
run "standalone_json_matches_module" {
  command = plan

  variables {
    enable_restrict_bedrock_foundation_models         = true
    enable_deny_bedrock_long_term_credentials         = true
    enable_deny_sagemaker_default_bucket_outside_org  = true
    enable_deny_bedrock_global_cross_region_inference = true
    allowed_bedrock_model_patterns = [
      "REPLACE_WITH_ALLOWED_MODEL_PATTERN_1",
      "REPLACE_WITH_ALLOWED_MODEL_PATTERN_2",
    ]
    allowed_bedrock_mantle_model_patterns = [
      "REPLACE_WITH_ALLOWED_MANTLE_MODEL_PATTERN_1",
      "REPLACE_WITH_ALLOWED_MANTLE_MODEL_PATTERN_2",
    ]
  }

  assert {
    condition = alltrue([
      for name, p in aws_organizations_policy.this :
      jsondecode(p.content) == jsondecode(file("${path.module}/../../policies/ai-ml-guardrails/${name}.json"))
    ])
    error_message = "A file in policies/ai-ml-guardrails/ differs from the policy the module renders."
  }
}

# GovCloud exemption ARNs (aws-us-gov partition) must pass validation and
# render unchanged; every resource ARN the module builds uses arn:*.
run "govcloud_exemption_arns_render" {
  command = plan

  variables {
    enable_restrict_bedrock_foundation_models         = true
    enable_deny_bedrock_long_term_credentials         = true
    enable_deny_sagemaker_default_bucket_outside_org  = true
    enable_deny_bedrock_global_cross_region_inference = true
    allowed_bedrock_model_patterns                    = ["anthropic.claude*", "amazon.titan*"]
    allowed_bedrock_mantle_model_patterns             = ["openai.gpt-oss-*"]
    bedrock_iam_user_exempt_principal_arns            = ["arn:aws-us-gov:iam::*:user/legacy-bedrock-*"]
    bedrock_logging_admin_role_arns                   = ["arn:aws-us-gov:iam::*:role/security-govcloud-bedrock-logging"]
  }

  assert {
    condition = jsondecode(aws_organizations_policy.this["deny-bedrock-long-term-credentials"].content).Statement[0].Condition.ArnNotLike == {
      "aws:PrincipalArn" = ["arn:aws-us-gov:iam::*:user/legacy-bedrock-*"]
    }
    error_message = "A GovCloud IAM user exemption must render as given."
  }

  assert {
    condition = jsondecode(aws_organizations_policy.this["deny-disable-bedrock-logging-and-guardrails"].content).Statement[2].Condition.ArnNotLike == {
      "aws:PrincipalArn" = ["arn:aws-us-gov:iam::*:role/security-govcloud-bedrock-logging"]
    }
    error_message = "A GovCloud logging admin role must render as given."
  }

  assert {
    condition     = !anytrue([for p in aws_organizations_policy.this : strcontains(p.content, "arn:aws:")])
    error_message = "No rendered AI/ML policy may hard-code the commercial partition."
  }
}
