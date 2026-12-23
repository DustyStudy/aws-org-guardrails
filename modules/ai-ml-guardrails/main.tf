locals {
  deny_disable_bedrock_logging_and_guardrails_content = jsonencode({
    Version = "2012-10-17"
    Statement = concat(
      [
        {
          Sid      = "DenyDisableBedrockInvocationLogging"
          Effect   = "Deny"
          Action   = "bedrock:DeleteModelInvocationLoggingConfiguration"
          Resource = "*"
        },
        {
          Sid      = "DenyDeleteBedrockGuardrails"
          Effect   = "Deny"
          Action   = "bedrock:DeleteGuardrail"
          Resource = "*"
        },
      ],
      # Put can turn logging off as surely as Delete: point it at another
      # bucket or drop text delivery. Only the listed roles (by default
      # security-*, which covers the enforcement Lambda) may still call it.
      # An empty list is an explicit opt-out and adds no deny.
      length(var.bedrock_logging_admin_role_arns) == 0 ? [] : [{
        Sid       = "DenyReconfigureBedrockInvocationLogging"
        Effect    = "Deny"
        Action    = "bedrock:PutModelInvocationLoggingConfiguration"
        Resource  = "*"
        Condition = { ArnNotLike = { "aws:PrincipalArn" = var.bedrock_logging_admin_role_arns } }
      }]
    )
  })

  restrict_bedrock_foundation_models_content = jsonencode({
    Version = "2012-10-17"
    Statement = concat([{
      Sid    = "DenyDisallowedFoundationModels"
      Effect = "Deny"
      # InvokeModel* also covers InvokeModelWithResponseStream and the
      # bidirectional stream. CreateModelInvocationJob is left out on
      # purpose: a NotResource deny could block batch jobs on allowed models.
      Action = "bedrock:InvokeModel*"
      # Inference profiles (e.g. us.anthropic.*, or us-gov.anthropic.* in
      # GovCloud) are separate resource ARNs
      # that Bedrock authorizes alongside the underlying foundation-model
      # ARN, so they're allowed here and the model allow-list still applies.
      NotResource = concat(
        [
          for pattern in var.allowed_bedrock_model_patterns :
          "arn:*:bedrock:*::foundation-model/${pattern}"
        ],
        [
          "arn:*:bedrock:*:*:inference-profile/*",
          "arn:*:bedrock:*:*:application-inference-profile/*",
        ]
      )
      }],
      # bedrock-mantle authorizes on a project ARN, so the model is only in
      # bedrock-mantle:Model. These three are all the actions that carry it.
      # A request without the key is denied (a missing key makes
      # StringNotLike true). An empty list leaves the condition out, which
      # denies every model there; null adds no statement.
      # https://docs.aws.amazon.com/bedrock/latest/userguide/model-access.html
      var.allowed_bedrock_mantle_model_patterns == null ? [] : [merge(
        {
          Sid      = "DenyDisallowedMantleModels"
          Effect   = "Deny"
          Action   = ["bedrock-mantle:CreateInference", "bedrock-mantle:CountTokens", "bedrock-mantle:CreateFineTuningJob"]
          Resource = "*"
        },
        length(var.allowed_bedrock_mantle_model_patterns) > 0 ? {
          Condition = { StringNotLike = { "bedrock-mantle:Model" = var.allowed_bedrock_mantle_model_patterns } }
        } : {}
      )]
    )
  })

  # Stolen long-term keys are validated and monetized through Bedrock within
  # minutes: GetCallerIdentity, then ListFoundationModels and a burst of
  # InvokeModel calls across Regions (Datadog Security Labs, 2026-09-18).
  # Humans should reach Bedrock through Identity Center and workloads
  # through roles, so an IAM user (access key, console password or Bedrock
  # API key, which is also bound to an IAM user) has no business here.
  # aws:PrincipalType is "User" for IAM users and "FederatedUser" for the
  # sessions their keys mint with sts:GetFederationToken, which would
  # otherwise get around the deny. Roles and Identity Center or SAML
  # sessions are "AssumedRole" and are not matched. The exemption lists user
  # ARNs, so an exempt user's federated sessions stay denied.
  deny_bedrock_long_term_credentials_content = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Sid    = "DenyBedrockToIamUsers"
      Effect = "Deny"
      # Prefix wildcards are deliberate: InvokeModel* also covers
      # InvokeModelWithResponseStream and the bidirectional stream (Converse
      # and ConverseStream authorize as InvokeModel*), and ListFoundationModel*
      # covers the agreement-offer listing used to enable a model.
      # bedrock-mantle is a second inference endpoint with its own IAM prefix:
      # denying bedrock:CallWithBearerToken alone leaves API keys working there.
      # https://docs.aws.amazon.com/bedrock/latest/userguide/api-keys-revoke.html
      Action = [
        "bedrock:InvokeModel*",
        "bedrock:CreateModelInvocationJob",
        "bedrock:InvokeAgent",
        "bedrock:CallWithBearerToken",
        "bedrock:ListFoundationModel*",
        "bedrock:GetFoundationModelAvailability",
        "bedrock:PutFoundationModelEntitlement",
        "bedrock-mantle:*",
      ]
      Resource = "*"
      Condition = merge(
        { StringEquals = { "aws:PrincipalType" = ["User", "FederatedUser"] } },
        length(var.bedrock_iam_user_exempt_principal_arns) > 0 ? {
          ArnNotLike = { "aws:PrincipalArn" = var.bedrock_iam_user_exempt_principal_arns }
        } : {}
      )
    }]
  })

  lockdown_sagemaker_notebooks_content = jsonencode({
    Version = "2012-10-17"
    Statement = concat([
      {
        # Both settings default to Enabled when the request leaves them out,
        # so Create must set them to Disabled explicitly (a missing key makes
        # StringNotEquals true). UpdateNotebookInstance cannot change
        # DirectInternetAccess, so only Create is in scope for it.
        Sid       = "DenySageMakerDirectInternetAccess"
        Effect    = "Deny"
        Action    = "sagemaker:CreateNotebookInstance"
        Resource  = "*"
        Condition = { StringNotEquals = { "sagemaker:DirectInternetAccess" = "Disabled" } }
      },
      {
        Sid       = "DenySageMakerRootAccess"
        Effect    = "Deny"
        Action    = "sagemaker:CreateNotebookInstance"
        Resource  = "*"
        Condition = { StringNotEquals = { "sagemaker:RootAccess" = "Disabled" } }
      },
      {
        # An update that leaves RootAccess out keeps the current value.
        Sid       = "DenySageMakerRootAccessOnUpdate"
        Effect    = "Deny"
        Action    = "sagemaker:UpdateNotebookInstance"
        Resource  = "*"
        Condition = { StringEquals = { "sagemaker:RootAccess" = "Enabled" } }
      },
      {
        Sid       = "DenySageMakerNotebookWithoutVPC"
        Effect    = "Deny"
        Action    = "sagemaker:CreateNotebookInstance"
        Resource  = "*"
        Condition = { Null = { "sagemaker:VpcSubnets" = "true" } }
      },
      ],
      # A lifecycle script runs as root on the notebook whatever RootAccess
      # says, so only the listed roles may write one.
      length(var.sagemaker_lifecycle_config_admin_role_arns) == 0 ? [] : [{
        Sid       = "DenySageMakerLifecycleConfigChanges"
        Effect    = "Deny"
        Action    = ["sagemaker:CreateNotebookInstanceLifecycleConfig", "sagemaker:UpdateNotebookInstanceLifecycleConfig"]
        Resource  = "*"
        Condition = { ArnNotLike = { "aws:PrincipalArn" = var.sagemaker_lifecycle_config_admin_role_arns } }
    }])
  })

  require_sagemaker_encryption_content = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid       = "DenySageMakerNotebookWithoutKMS"
        Effect    = "Deny"
        Action    = "sagemaker:CreateNotebookInstance"
        Resource  = "*"
        Condition = { Null = { "sagemaker:VolumeKmsKey" = "true" } }
      },
      {
        # Tuning, processing, transform and Autopilot jobs write the same
        # training data and model artifacts as training jobs. The Service
        # Authorization Reference lists only the ...Arn keys for these
        # actions; the older key is proven live for training jobs only. One
        # Null block ANDs its keys, so a job is denied only when neither is
        # present.
        Sid       = "DenySageMakerJobWithoutVolumeKMS"
        Effect    = "Deny"
        Action    = local.sagemaker_job_actions
        Resource  = "*"
        Condition = { Null = { "sagemaker:VolumeKmsKey" = "true", "sagemaker:VolumeKmsKeyArn" = "true" } }
      },
      {
        Sid       = "DenySageMakerJobWithoutOutputKMS"
        Effect    = "Deny"
        Action    = local.sagemaker_job_actions
        Resource  = "*"
        Condition = { Null = { "sagemaker:OutputKmsKey" = "true", "sagemaker:OutputKmsKeyArn" = "true" } }
      },
    ]
  })

  sagemaker_job_actions = [
    "sagemaker:CreateAutoMLJob",
    "sagemaker:CreateAutoMLJobV2",
    "sagemaker:CreateHyperParameterTuningJob",
    "sagemaker:CreateProcessingJob",
    "sagemaker:CreateTrainingJob",
    "sagemaker:CreateTransformJob",
  ]

  # SageMaker Python SDK default_bucket() builds a predictable name,
  # sagemaker-<region>-<account-id>, and before 2.257.3 / 3.10.0 never checked
  # who owns it. Someone who creates that bucket first in their own account
  # receives uploaded training code and can swap it, so the job runs their
  # code with the execution role (AWS bulletin 2026-142-AWS, CVE-2026-112408).
  # The ARN pattern matches only that shape (a Region ending in -<digit>,
  # then a 12-digit account ID), so AWS-owned sample buckets such as
  # sagemaker-sample-files are left alone. A bucket owned outside the
  # organization has a different or no aws:ResourceOrgID, so it is denied.
  deny_sagemaker_default_bucket_outside_org_content = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Sid    = "DenySageMakerDefaultBucketOutsideOrg"
      Effect = "Deny"
      Action = [
        "s3:GetObject*",
        "s3:PutObject*",
        "s3:ListBucket",
        "s3:GetBucketLocation",
      ]
      Resource = [
        "arn:*:s3:::sagemaker-*-?-????????????",
        "arn:*:s3:::sagemaker-*-?-????????????/*",
      ]
      Condition = {
        StringNotEquals = { "aws:ResourceOrgID" = "$${aws:PrincipalOrgID}" }
      }
    }]
  })

  # Global cross-Region inference profiles (global.*) send a request to any
  # supported commercial Region worldwide, which breaks a US-only data
  # boundary and gives a stolen key the largest quota: in Wiz's 2026-10-30
  # report the key allowed global.* kept most attacker calls working, while
  # a us.*-only key was mostly throttled. Bedrock authorizes a global call
  # against the Region-agnostic foundation model with aws:RequestedRegion
  # "unspecified", and bedrock:InferenceProfileArn names the global profile.
  # This is the SCP from the Bedrock user guide ("Disable global cross-Region
  # inference"), with arn:* so it renders the same in every partition.
  # bedrock:* is deliberate: the condition only matches global-profile
  # inference, and new invoke actions are covered without an update.
  # Geographic profiles such as us.* are not affected.
  deny_bedrock_global_cross_region_inference_content = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Sid      = "DenyBedrockGlobalCrossRegionInference"
      Effect   = "Deny"
      Action   = "bedrock:*"
      Resource = "*"
      Condition = {
        StringEquals = { "aws:RequestedRegion" = "unspecified" }
        ArnLike      = { "bedrock:InferenceProfileArn" = "arn:*:bedrock:*:*:inference-profile/global.*" }
      }
    }]
  })

  policies = {
    deny-disable-bedrock-logging-and-guardrails = {
      enabled     = var.enable_deny_disable_bedrock_logging_and_guardrails
      description = "Denies disabling Bedrock model invocation logging or deleting Bedrock Guardrails."
      content     = local.deny_disable_bedrock_logging_and_guardrails_content
    }
    restrict-bedrock-foundation-models = {
      enabled     = var.enable_restrict_bedrock_foundation_models
      description = "Restricts Bedrock model invocation to an allow-listed set of foundation models."
      content     = local.restrict_bedrock_foundation_models_content
    }
    deny-bedrock-long-term-credentials = {
      enabled     = var.enable_deny_bedrock_long_term_credentials
      description = "Denies Bedrock model discovery, access and invocation to IAM users (long-term keys and Bedrock API keys)."
      content     = local.deny_bedrock_long_term_credentials_content
    }
    deny-bedrock-global-cross-region-inference = {
      enabled     = var.enable_deny_bedrock_global_cross_region_inference
      description = "Denies Bedrock inference through global cross-Region inference profiles (global.*), which route to any commercial Region."
      content     = local.deny_bedrock_global_cross_region_inference_content
    }
    deny-sagemaker-default-bucket-outside-org = {
      enabled     = var.enable_deny_sagemaker_default_bucket_outside_org
      description = "Denies S3 access to SageMaker default-bucket names (sagemaker-<region>-<account>) owned outside the organization."
      content     = local.deny_sagemaker_default_bucket_outside_org_content
    }
    lockdown-sagemaker-notebooks = {
      enabled     = var.enable_lockdown_sagemaker_notebooks
      description = "Denies SageMaker notebook instances with direct internet access, root access, or no VPC."
      content     = local.lockdown_sagemaker_notebooks_content
    }
    require-sagemaker-encryption = {
      enabled     = var.enable_require_sagemaker_encryption
      description = "Denies SageMaker notebook instances and training jobs that don't specify a KMS key."
      content     = local.require_sagemaker_encryption_content
    }
  }

  enabled_policies = { for name, p in local.policies : name => p if p.enabled }

  attachments = {
    for pair in setproduct(keys(local.enabled_policies), var.target_ids) :
    "${pair[0]}|${pair[1]}" => { policy_name = pair[0], target_id = pair[1] }
  }
}

resource "aws_organizations_policy" "this" {
  for_each = local.enabled_policies

  name        = "${var.name_prefix}-${each.key}"
  description = each.value.description
  type        = "SERVICE_CONTROL_POLICY"
  content     = each.value.content
}

resource "aws_organizations_policy_attachment" "this" {
  for_each = local.attachments

  policy_id = aws_organizations_policy.this[each.value.policy_name].id
  target_id = each.value.target_id
}
