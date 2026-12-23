# Live proof of the detective and remediation modules: ai-agent-iam-auditor,
# bedrock-logging-enforcement and both sagemaker-notebook-exposure variants.
# Written for aws-us-gov: both providers use FIPS endpoints.
#
# The two notebook variants subscribe to the same event and must not share an
# account and region, so config-rule goes to the second region.
#
# Proof-only. Do not apply while proof/govcloud or proof/run2 is applied: their
# SCPs deny the notebooks and logging changes this probe makes. See README.md.

terraform {
  required_version = ">= 1.9"

  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = ">= 6.0, < 7.0"
    }
    archive = {
      source  = "hashicorp/archive"
      version = ">= 2.4.0"
    }
  }
}

variable "sandbox_profile" {
  description = "AWS CLI profile for an administrator in the member account under test (exempt from the organization's Config protections)."
  type        = string
}

variable "sandbox_account_id" {
  description = "The member account under test. Terraform refuses to run in any other account."
  type        = string
}

variable "region" {
  description = "Region for the auditor, the logging enforcement and the event-driven notebook module."
  type        = string
  default     = "us-gov-west-1"
}

variable "config_region" {
  description = "A second allowed region for the config-rule notebook module. It must have no Config recorder yet."
  type        = string
  default     = "us-gov-east-1"

  validation {
    condition     = var.config_region != var.region
    error_message = "config_region must differ from region: the two notebook modules cannot share a region."
  }
}

provider "aws" {
  profile             = var.sandbox_profile
  region              = var.region
  use_fips_endpoint   = true
  allowed_account_ids = [var.sandbox_account_id]
}

provider "aws" {
  alias               = "config"
  profile             = var.sandbox_profile
  region              = var.config_region
  use_fips_endpoint   = true
  allowed_account_ids = [var.sandbox_account_id]
}

data "aws_partition" "current" {}

locals {
  partition = data.aws_partition.current.partition
  probe     = "guardrails-probe"
}

# --- Modules under test ------------------------------------------------------
# Defaults, except: a five-minute schedule so the EventBridge path runs during
# the probe, and no reserved concurrency (new accounts have a limit of 10).

module "auditor" {
  source = "../../modules/ai-agent-iam-auditor"

  schedule_expression            = "rate(5 minutes)"
  reserved_concurrent_executions = null

  # The first scheduled run must already see the fixtures.
  depends_on = [aws_iam_role_policy.fixture]
}

module "logging" {
  source = "../../modules/bedrock-logging-enforcement"

  schedule_expression            = "rate(5 minutes)"
  reserved_concurrent_executions = null
}

module "notebook_event" {
  source = "../../modules/sagemaker-notebook-exposure/event-driven"

  reserved_concurrent_executions = null
}

module "notebook_config" {
  source = "../../modules/sagemaker-notebook-exposure/config-rule"

  providers = {
    aws = aws.config
  }

  reserved_concurrent_executions = null

  depends_on = [aws_config_configuration_recorder_status.probe]
}

# --- Inboxes: what the modules' SNS topics deliver ----------------------------

locals {
  topics = {
    auditor        = module.auditor.sns_topic_arn
    logging        = module.logging.sns_topic_arn
    notebook_event = module.notebook_event.sns_topic_arn
  }
}

resource "aws_sqs_queue" "inbox" {
  name                    = "${local.probe}-inbox"
  sqs_managed_sse_enabled = true
}

resource "aws_sqs_queue" "inbox_config" {
  provider = aws.config

  name                    = "${local.probe}-inbox"
  sqs_managed_sse_enabled = true
}

data "aws_iam_policy_document" "inbox" {
  for_each = {
    main   = { queue = aws_sqs_queue.inbox.arn, topics = values(local.topics) }
    config = { queue = aws_sqs_queue.inbox_config.arn, topics = [module.notebook_config.sns_topic_arn] }
  }

  statement {
    actions   = ["sqs:SendMessage"]
    resources = [each.value.queue]
    principals {
      type        = "Service"
      identifiers = ["sns.amazonaws.com"]
    }
    condition {
      test     = "ArnEquals"
      variable = "aws:SourceArn"
      values   = each.value.topics
    }
  }
}

resource "aws_sqs_queue_policy" "inbox" {
  queue_url = aws_sqs_queue.inbox.id
  policy    = data.aws_iam_policy_document.inbox["main"].json
}

resource "aws_sqs_queue_policy" "inbox_config" {
  provider = aws.config

  queue_url = aws_sqs_queue.inbox_config.id
  policy    = data.aws_iam_policy_document.inbox["config"].json
}

resource "aws_sns_topic_subscription" "inbox" {
  for_each = local.topics

  topic_arn = each.value
  protocol  = "sqs"
  endpoint  = aws_sqs_queue.inbox.arn
}

resource "aws_sns_topic_subscription" "inbox_config" {
  provider = aws.config

  topic_arn = module.notebook_config.sns_topic_arn
  protocol  = "sqs"
  endpoint  = aws_sqs_queue.inbox_config.arn
}

# --- Auditor fixtures ----------------------------------------------------------
# "wide" and "tool" are the over-permissioned roles the auditor must report.
# AWSDenyAll as their permissions boundary makes the grants unusable; the
# auditor reads policies, not boundaries, so it still sees them.

locals {
  fixture_roles = {
    # Trusted by Bedrock, too broad: found by the trust-policy scan.
    wide = { service = "bedrock.amazonaws.com", action = "s3:*", resource = "*" }
    # Trusted by Bedrock, scoped: must not be reported.
    scoped = {
      service  = "bedrock.amazonaws.com"
      action   = "s3:GetObject"
      resource = "arn:${local.partition}:s3:::${local.probe}-missing/*"
    }
    # Trusted by SageMaker, one secret-reading action on every secret.
    # The auditor's other path, roles behind Bedrock Agent action groups, has
    # no fixture: AWS closed Bedrock Agents Classic to new accounts on 2026-07-30.
    tool = { service = "sagemaker.amazonaws.com", action = "secretsmanager:GetSecretValue", resource = "*" }
  }
}

resource "aws_iam_role" "fixture" {
  for_each = local.fixture_roles

  name                 = "${local.probe}-${each.key}"
  permissions_boundary = "arn:${local.partition}:iam::aws:policy/AWSDenyAll"

  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { Service = each.value.service }
      Action    = "sts:AssumeRole"
    }]
  })
}

#trivy:ignore:AWS-0345 Over-permissioned on purpose, and capped by an AWSDenyAll boundary.
resource "aws_iam_role_policy" "fixture" {
  #checkov:skip=CKV_AWS_355:Over-permissioned on purpose, and capped by an AWSDenyAll boundary.
  #checkov:skip=CKV_AWS_290:Over-permissioned on purpose, and capped by an AWSDenyAll boundary.
  #checkov:skip=CKV_AWS_288:Over-permissioned on purpose, and capped by an AWSDenyAll boundary.
  #checkov:skip=CKV_AWS_289:Over-permissioned on purpose, and capped by an AWSDenyAll boundary.
  #checkov:skip=CKV_AWS_287:Over-permissioned on purpose, and capped by an AWSDenyAll boundary.
  for_each = local.fixture_roles

  name = "probe"
  role = aws_iam_role.fixture[each.key].id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Sid      = "ProofFixture"
      Effect   = "Allow"
      Action   = each.value.action
      Resource = each.value.resource
    }]
  })
}

# Execution role for the probe's notebooks. It may only place a notebook in a subnet.
resource "aws_iam_role" "notebook" {
  name = "${local.probe}-notebook"

  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { Service = "sagemaker.amazonaws.com" }
      Action    = "sts:AssumeRole"
      Condition = { StringEquals = { "aws:SourceAccount" = var.sandbox_account_id } }
    }]
  })
}

resource "aws_iam_role_policy" "notebook" {
  #checkov:skip=CKV_AWS_355:These EC2 calls are made before the interface exists, or have no resource-level support.
  #checkov:skip=CKV_AWS_290:These EC2 calls are made before the interface exists, or have no resource-level support.
  #checkov:skip=CKV_AWS_289:SageMaker needs CreateNetworkInterfacePermission to attach the notebook to the subnet.
  name = "network"
  role = aws_iam_role.notebook.id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect = "Allow"
      Action = [
        "ec2:CreateNetworkInterface",
        "ec2:CreateNetworkInterfacePermission",
        "ec2:DeleteNetworkInterface",
        "ec2:DeleteNetworkInterfacePermission",
        "ec2:DescribeDhcpOptions",
        "ec2:DescribeNetworkInterfaces",
        "ec2:DescribeSecurityGroups",
        "ec2:DescribeSubnets",
        "ec2:DescribeVpcs",
      ]
      Resource = "*"
    }]
  })
}

# --- Notebook fixtures ----------------------------------------------------------
# A subnet with no route out, for the notebook that has root access but no
# direct internet access. A VPC, subnet and security group cost nothing.

resource "aws_vpc" "probe" {
  #checkov:skip=CKV2_AWS_11:An empty VPC with no route out, kept for an hour.
  cidr_block = "10.99.0.0/24"
  tags       = { Name = local.probe }
}

resource "aws_default_security_group" "probe" {
  vpc_id = aws_vpc.probe.id
}

resource "aws_subnet" "probe" {
  vpc_id     = aws_vpc.probe.id
  cidr_block = "10.99.0.0/25"
  tags       = { Name = local.probe }
}

resource "aws_security_group" "probe" {
  #checkov:skip=CKV2_AWS_5:Attached to the notebook the probe creates.
  name        = local.probe
  description = "Live proof: no ingress and no egress."
  vpc_id      = aws_vpc.probe.id
}

# --- Config recorder for the config-rule variant ----------------------------------

resource "aws_s3_bucket" "config" {
  #checkov:skip=CKV_AWS_144:Proof-only bucket that lives for an hour.
  #checkov:skip=CKV_AWS_145:S3 server access log delivery, which this bucket also receives, supports SSE-S3 only.
  #checkov:skip=CKV2_AWS_61:Proof-only bucket that lives for an hour.
  #checkov:skip=CKV2_AWS_62:Proof-only bucket that lives for an hour.
  provider = aws.config

  bucket        = "${local.probe}-config-${var.sandbox_account_id}"
  force_destroy = true
}

resource "aws_s3_bucket_public_access_block" "config" {
  provider = aws.config

  bucket                  = aws_s3_bucket.config.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_s3_bucket_versioning" "config" {
  provider = aws.config

  bucket = aws_s3_bucket.config.id
  versioning_configuration {
    status = "Enabled"
  }
}

resource "aws_s3_bucket_logging" "config" {
  provider = aws.config

  bucket        = aws_s3_bucket.config.id
  target_bucket = aws_s3_bucket.config.id
  target_prefix = "access-logs/"
}

data "aws_iam_policy_document" "config_bucket" {
  statement {
    sid       = "ConfigDelivery"
    actions   = ["s3:GetBucketAcl", "s3:ListBucket", "s3:PutObject"]
    resources = [aws_s3_bucket.config.arn, "${aws_s3_bucket.config.arn}/*"]
    principals {
      type        = "Service"
      identifiers = ["config.amazonaws.com"]
    }
    condition {
      test     = "StringEquals"
      variable = "aws:SourceAccount"
      values   = [var.sandbox_account_id]
    }
  }

  statement {
    sid       = "AccessLogDelivery"
    actions   = ["s3:PutObject"]
    resources = ["${aws_s3_bucket.config.arn}/access-logs/*"]
    principals {
      type        = "Service"
      identifiers = ["logging.s3.amazonaws.com"]
    }
    condition {
      test     = "StringEquals"
      variable = "aws:SourceAccount"
      values   = [var.sandbox_account_id]
    }
  }

  statement {
    sid       = "DenyInsecureTransport"
    effect    = "Deny"
    actions   = ["s3:*"]
    resources = [aws_s3_bucket.config.arn, "${aws_s3_bucket.config.arn}/*"]
    principals {
      type        = "*"
      identifiers = ["*"]
    }
    condition {
      test     = "Bool"
      variable = "aws:SecureTransport"
      values   = ["false"]
    }
  }
}

resource "aws_s3_bucket_policy" "config" {
  provider = aws.config

  bucket = aws_s3_bucket.config.id
  policy = data.aws_iam_policy_document.config_bucket.json
}

# A plain role, not the Config service-linked role: destroying this stack must
# not remove a service-linked role that something else in the account may need.
resource "aws_iam_role" "config" {
  name = "${local.probe}-config-recorder"

  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { Service = "config.amazonaws.com" }
      Action    = "sts:AssumeRole"
      Condition = { StringEquals = { "aws:SourceAccount" = var.sandbox_account_id } }
    }]
  })
}

resource "aws_iam_role_policy_attachment" "config" {
  role       = aws_iam_role.config.name
  policy_arn = "arn:${local.partition}:iam::aws:policy/service-role/AWS_ConfigRole"
}

resource "aws_iam_role_policy" "config_delivery" {
  name = "delivery"
  role = aws_iam_role.config.id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      { Effect = "Allow", Action = "s3:PutObject", Resource = "${aws_s3_bucket.config.arn}/AWSLogs/*" },
      { Effect = "Allow", Action = "s3:GetBucketAcl", Resource = aws_s3_bucket.config.arn },
    ]
  })
}

resource "aws_config_configuration_recorder" "probe" {
  #checkov:skip=CKV2_AWS_48:Records notebooks only, to keep the proof cheap.
  provider = aws.config

  name     = local.probe
  role_arn = aws_iam_role.config.arn

  recording_group {
    all_supported  = false
    resource_types = ["AWS::SageMaker::NotebookInstance"]
  }
}

resource "aws_config_delivery_channel" "probe" {
  provider = aws.config

  name           = local.probe
  s3_bucket_name = aws_s3_bucket.config.id

  depends_on = [
    aws_config_configuration_recorder.probe,
    aws_iam_role_policy.config_delivery,
    aws_s3_bucket_policy.config,
  ]
}

resource "aws_config_configuration_recorder_status" "probe" {
  #checkov:skip=CKV2_AWS_45:Records notebooks only, to keep the proof cheap.
  provider = aws.config

  name       = aws_config_configuration_recorder.probe.name
  is_enabled = true

  depends_on = [aws_config_delivery_channel.probe]
}

# --- Read by probe.py ----------------------------------------------------------------

output "probe" {
  value = {
    account_id    = var.sandbox_account_id
    partition     = local.partition
    region        = var.region
    config_region = var.config_region

    inbox_url        = aws_sqs_queue.inbox.id
    config_inbox_url = aws_sqs_queue.inbox_config.id

    auditor_function  = module.auditor.lambda_function_arn
    notebook_function = module.notebook_event.lambda_function_arn
    config_rule_name  = module.notebook_config.config_rule_name

    dead_letter_queue_arns = {
      auditor         = module.auditor.dead_letter_queue_arn
      logging         = module.logging.dead_letter_queue_arn
      notebook_event  = module.notebook_event.dead_letter_queue_arn
      notebook_config = module.notebook_config.dead_letter_queue_arn
    }
    topic_arns = merge(local.topics, { notebook_config = module.notebook_config.sns_topic_arn })

    bedrock_log_bucket = module.logging.bedrock_log_bucket_name
    bedrock_log_group  = module.logging.bedrock_log_group_name

    wide_role         = aws_iam_role.fixture["wide"].name
    scoped_role       = aws_iam_role.fixture["scoped"].name
    tool_role         = aws_iam_role.fixture["tool"].name
    notebook_role_arn = aws_iam_role.notebook.arn
    subnet_id         = aws_subnet.probe.id
    security_group_id = aws_security_group.probe.id
  }
}
