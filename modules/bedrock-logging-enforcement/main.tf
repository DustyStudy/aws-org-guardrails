data "aws_partition" "current" {}
data "aws_caller_identity" "current" {}
data "aws_region" "current" {}

data "archive_file" "lambda_zip" {
  type        = "zip"
  source_file = "${path.module}/lambda/enforce_bedrock_logging.py"
  output_path = "${path.module}/build/lambda.zip"
}

resource "aws_sns_topic" "enforcement" {
  name              = "${var.name_prefix}-bedrock-logging-drift"
  kms_master_key_id = aws_kms_key.log_encryption.arn
}

resource "aws_sns_topic_subscription" "email" {
  count     = var.notification_email != "" ? 1 : 0
  topic_arn = aws_sns_topic.enforcement.arn
  protocol  = "email"
  endpoint  = var.notification_email
}

resource "aws_kms_key" "log_encryption" {
  description             = "Encrypts the ${var.name_prefix} Bedrock logging enforcement Lambda's log group, DLQ, SNS topic, environment variables, and both Bedrock log destinations."
  enable_key_rotation     = true
  deletion_window_in_days = 30

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid       = "EnableIAMUserPermissions"
        Effect    = "Allow"
        Principal = { AWS = "arn:${data.aws_partition.current.partition}:iam::${data.aws_caller_identity.current.account_id}:root" }
        Action    = "kms:*"
        Resource  = "*"
      },
      {
        Sid       = "AllowCloudWatchLogsUseOfKey"
        Effect    = "Allow"
        Principal = { Service = "logs.${data.aws_region.current.region}.amazonaws.com" }
        Action = [
          "kms:Encrypt*",
          "kms:Decrypt*",
          "kms:ReEncrypt*",
          "kms:GenerateDataKey*",
          "kms:Describe*",
        ]
        Resource = "*"
        Condition = {
          ArnLike = {
            "kms:EncryptionContext:aws:logs:arn" = [
              "arn:${data.aws_partition.current.partition}:logs:${data.aws_region.current.region}:${data.aws_caller_identity.current.account_id}:log-group:/aws/lambda/${var.name_prefix}-enforce-bedrock-logging",
              "arn:${data.aws_partition.current.partition}:logs:${data.aws_region.current.region}:${data.aws_caller_identity.current.account_id}:log-group:${var.name_prefix}-bedrock-invocation-logs",
            ]
          }
        }
      },
      {
        # Bedrock writes invocation logs to the SSE-KMS bucket below.
        # https://docs.aws.amazon.com/bedrock/latest/userguide/model-invocation-logging.html
        Sid       = "AllowBedrockLogDeliveryToS3"
        Effect    = "Allow"
        Principal = { Service = "bedrock.amazonaws.com" }
        Action    = "kms:GenerateDataKey"
        Resource  = "*"
        Condition = {
          StringEquals = { "aws:SourceAccount" = data.aws_caller_identity.current.account_id }
          ArnLike      = { "aws:SourceArn" = "arn:${data.aws_partition.current.partition}:bedrock:${data.aws_region.current.region}:${data.aws_caller_identity.current.account_id}:*" }
        }
      },
      {
        Sid       = "AllowSQSUseOfKey"
        Effect    = "Allow"
        Principal = { Service = "sqs.amazonaws.com" }
        Action    = ["kms:GenerateDataKey*", "kms:Decrypt"]
        Resource  = "*"
        Condition = {
          StringEquals = { "kms:CallerAccount" = data.aws_caller_identity.current.account_id }
        }
      },
      {
        # The failure alarms publish to the topic this key encrypts.
        # https://repost.aws/knowledge-center/cloudwatch-configure-alarm-sns
        Sid       = "AllowCloudWatchAlarmsUseOfKey"
        Effect    = "Allow"
        Principal = { Service = "cloudwatch.amazonaws.com" }
        Action    = ["kms:Decrypt", "kms:GenerateDataKey*"]
        Resource  = "*"
        Condition = {
          StringEquals = { "aws:SourceAccount" = data.aws_caller_identity.current.account_id }
        }
      },
    ]
  })
}

resource "aws_sqs_queue" "dlq" {
  name                      = "${var.name_prefix}-enforcement-dlq"
  kms_master_key_id         = aws_kms_key.log_encryption.arn
  message_retention_seconds = 1209600
}

resource "aws_s3_bucket" "bedrock_logs" {
  # checkov:skip=CKV_AWS_144: Cross-region replication omitted for this
  # starter template - add if your compliance regime requires geographic
  # redundancy.
  # checkov:skip=CKV_AWS_19: Encryption IS configured, via the separate
  # aws_s3_bucket_server_side_encryption_configuration resource below (the
  # syntax the AWS provider v4+ requires). This is a known, long-standing
  # Checkov limitation with detecting the split-resource S3 pattern
  # (bridgecrewio/checkov issues #3277, #3847, #4624, among others).
  # checkov:skip=CKV_AWS_21: Same root cause as CKV_AWS_19 above -
  # versioning IS enabled, via the separate aws_s3_bucket_versioning
  # resource below; Checkov's split-resource detection doesn't reliably
  # associate it with this bucket.
  # Keep the original name whenever it fits S3's 63 characters, so an existing
  # bucket is not replaced; the shorter form only where it would not fit
  # (the default prefix: 64 characters).
  bucket = (
    length("${var.name_prefix}-bedrock-invocation-logs-${data.aws_caller_identity.current.account_id}") <= 63
    ? "${var.name_prefix}-bedrock-invocation-logs-${data.aws_caller_identity.current.account_id}"
    # "-inv-logs-", not "-invocation-logs-": prefix "x-bedrock" must not reproduce prefix "x"'s legacy name.
    : "${var.name_prefix}-inv-logs-${data.aws_caller_identity.current.account_id}"
  )
}

resource "aws_s3_bucket_notification" "bedrock_logs" {
  bucket      = aws_s3_bucket.bedrock_logs.id
  eventbridge = true
}

resource "aws_s3_bucket_public_access_block" "bedrock_logs" {
  bucket                  = aws_s3_bucket.bedrock_logs.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_s3_bucket_versioning" "bedrock_logs" {
  bucket = aws_s3_bucket.bedrock_logs.id
  versioning_configuration {
    status = "Enabled"
  }
}

resource "aws_s3_bucket_server_side_encryption_configuration" "bedrock_logs" {
  bucket = aws_s3_bucket.bedrock_logs.id
  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm     = "aws:kms"
      kms_master_key_id = aws_kms_key.log_encryption.arn
    }
    bucket_key_enabled = true
  }
}

resource "aws_s3_bucket_lifecycle_configuration" "bedrock_logs" {
  bucket = aws_s3_bucket.bedrock_logs.id

  rule {
    id     = "ExpireOldLogs"
    status = "Enabled"

    expiration {
      days = 365
    }

    abort_incomplete_multipart_upload {
      days_after_initiation = 7
    }
  }
}

resource "aws_s3_bucket_policy" "bedrock_logs" {
  bucket = aws_s3_bucket.bedrock_logs.id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid       = "AllowBedrockLogDelivery"
        Effect    = "Allow"
        Principal = { Service = "bedrock.amazonaws.com" }
        Action    = "s3:PutObject"
        Resource  = "${aws_s3_bucket.bedrock_logs.arn}/*"
        Condition = {
          StringEquals = { "aws:SourceAccount" = data.aws_caller_identity.current.account_id }
          ArnLike      = { "aws:SourceArn" = "arn:${data.aws_partition.current.partition}:bedrock:${data.aws_region.current.region}:${data.aws_caller_identity.current.account_id}:*" }
        }
      },
      {
        # Bedrock delivers over TLS, so this never matches its writes.
        Sid       = "DenyInsecureTransport"
        Effect    = "Deny"
        Principal = "*"
        Action    = "s3:*"
        Resource  = [aws_s3_bucket.bedrock_logs.arn, "${aws_s3_bucket.bedrock_logs.arn}/*"]
        Condition = {
          Bool = { "aws:SecureTransport" = "false" }
        }
      },
    ]
  })
}

resource "aws_s3_bucket_logging" "bedrock_logs" {
  bucket        = aws_s3_bucket.bedrock_logs.id
  target_bucket = aws_s3_bucket.access_logs.id
  target_prefix = "bedrock-invocation-logs/"
}

# Server access logs for the invocation-log bucket: who read or deleted the
# prompts and completions. S3 cannot deliver access logs to an SSE-KMS
# bucket, so this one uses SSE-S3.
#trivy:ignore:AWS-0089 The access-log bucket does not log to itself.
resource "aws_s3_bucket" "access_logs" {
  # checkov:skip=CKV_AWS_18: The access-log bucket does not log to itself.
  # checkov:skip=CKV_AWS_144: Cross-region replication omitted, as for the log bucket.
  # checkov:skip=CKV_AWS_145: S3 server access log delivery supports SSE-S3 only.
  # checkov:skip=CKV2_AWS_62: Event notifications are not needed for access logs.
  # checkov:skip=CKV_AWS_19: Encryption is configured in the separate SSE resource below.
  # checkov:skip=CKV_AWS_21: Versioning is configured in the separate versioning resource below.
  bucket = "${var.name_prefix}-access-logs-${data.aws_caller_identity.current.account_id}"
}

resource "aws_s3_bucket_public_access_block" "access_logs" {
  bucket                  = aws_s3_bucket.access_logs.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_s3_bucket_versioning" "access_logs" {
  bucket = aws_s3_bucket.access_logs.id
  versioning_configuration {
    status = "Enabled"
  }
}

# Server access log delivery supports SSE-S3 target buckets only, not SSE-KMS.
#trivy:ignore:AWS-0132 S3 server access log delivery supports SSE-S3 only.
resource "aws_s3_bucket_server_side_encryption_configuration" "access_logs" {
  bucket = aws_s3_bucket.access_logs.id
  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm = "AES256"
    }
  }
}

resource "aws_s3_bucket_lifecycle_configuration" "access_logs" {
  bucket = aws_s3_bucket.access_logs.id

  rule {
    id     = "ExpireOldLogs"
    status = "Enabled"

    expiration {
      days = 365
    }

    noncurrent_version_expiration {
      noncurrent_days = 30
    }

    abort_incomplete_multipart_upload {
      days_after_initiation = 7
    }
  }
}

resource "aws_s3_bucket_policy" "access_logs" {
  bucket = aws_s3_bucket.access_logs.id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid       = "AllowServerAccessLogDelivery"
        Effect    = "Allow"
        Principal = { Service = "logging.s3.amazonaws.com" }
        Action    = "s3:PutObject"
        Resource  = "${aws_s3_bucket.access_logs.arn}/*"
        Condition = {
          StringEquals = { "aws:SourceAccount" = data.aws_caller_identity.current.account_id }
          ArnLike      = { "aws:SourceArn" = aws_s3_bucket.bedrock_logs.arn }
        }
      },
      {
        Sid       = "DenyInsecureTransport"
        Effect    = "Deny"
        Principal = "*"
        Action    = "s3:*"
        Resource  = [aws_s3_bucket.access_logs.arn, "${aws_s3_bucket.access_logs.arn}/*"]
        Condition = {
          Bool = { "aws:SecureTransport" = "false" }
        }
      },
    ]
  })
}

resource "aws_cloudwatch_log_group" "bedrock_logs" {
  name              = "${var.name_prefix}-bedrock-invocation-logs"
  retention_in_days = 365
  kms_key_id        = aws_kms_key.log_encryption.arn
}

resource "aws_iam_role" "bedrock_to_cloudwatch" {
  name = "${var.name_prefix}-bedrock-cloudwatch-role"

  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { Service = "bedrock.amazonaws.com" }
      Action    = "sts:AssumeRole"
      Condition = {
        StringEquals = { "aws:SourceAccount" = data.aws_caller_identity.current.account_id }
        ArnLike      = { "aws:SourceArn" = "arn:${data.aws_partition.current.partition}:bedrock:${data.aws_region.current.region}:${data.aws_caller_identity.current.account_id}:*" }
      }
    }]
  })
}

resource "aws_iam_role_policy" "bedrock_to_cloudwatch" {
  name = "${var.name_prefix}-bedrock-cloudwatch-policy"
  role = aws_iam_role.bedrock_to_cloudwatch.id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect   = "Allow"
      Action   = ["logs:CreateLogStream", "logs:PutLogEvents"]
      Resource = "${aws_cloudwatch_log_group.bedrock_logs.arn}:*"
    }]
  })
}

resource "aws_iam_role" "lambda_exec" {
  # Under the security- prefix that scp-baseline protects, because the
  # ai-ml-guardrails logging deny exempts security-* roles by default: an
  # unprotected name could be re-trusted by an account admin.
  name = "security-${var.name_prefix}-logging-role"

  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { Service = "lambda.amazonaws.com" }
      Action    = "sts:AssumeRole"
    }]
  })
}

resource "aws_iam_role_policy" "lambda_exec" {
  name = "${var.name_prefix}-bedrock-logging-policy"
  role = aws_iam_role.lambda_exec.id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        # The log group is created below, so the function only writes to it.
        Effect   = "Allow"
        Action   = ["logs:CreateLogStream", "logs:PutLogEvents"]
        Resource = "${aws_cloudwatch_log_group.lambda.arn}:*"
      },
      {
        # Bedrock's account-level logging configuration APIs are not
        # resource-scopable - "*" is required.
        Effect = "Allow"
        Action = [
          "bedrock:GetModelInvocationLoggingConfiguration",
          "bedrock:PutModelInvocationLoggingConfiguration",
        ]
        Resource = "*"
      },
      {
        # The logging configuration hands Bedrock this role for CloudWatch
        # delivery. Scoped to exactly that role and only to Bedrock.
        Effect   = "Allow"
        Action   = ["iam:PassRole"]
        Resource = aws_iam_role.bedrock_to_cloudwatch.arn
        Condition = {
          StringEquals = { "iam:PassedToService" = "bedrock.amazonaws.com" }
        }
      },
      {
        Effect   = "Allow"
        Action   = ["sns:Publish"]
        Resource = aws_sns_topic.enforcement.arn
      },
      {
        Effect   = "Allow"
        Action   = ["sqs:SendMessage"]
        Resource = aws_sqs_queue.dlq.arn
      },
      {
        Effect   = "Allow"
        Action   = ["kms:Decrypt", "kms:GenerateDataKey*"]
        Resource = aws_kms_key.log_encryption.arn
      },
      {
        Effect   = "Allow"
        Action   = ["xray:PutTraceSegments", "xray:PutTelemetryRecords"]
        Resource = "*"
      },
    ]
  })
}

resource "aws_lambda_function" "enforcement" {
  # checkov:skip=CKV_AWS_117: Control-plane only Lambda (Bedrock/SNS/SQS
  # APIs over public AWS endpoints) - no customer VPC resources touched.
  function_name                  = "${var.name_prefix}-enforce-bedrock-logging"
  description                    = "Checks and enforces Bedrock model invocation logging configuration."
  role                           = aws_iam_role.lambda_exec.arn
  handler                        = "enforce_bedrock_logging.lambda_handler"
  runtime                        = "python3.12"
  timeout                        = 30
  memory_size                    = 128
  reserved_concurrent_executions = var.reserved_concurrent_executions
  filename                       = data.archive_file.lambda_zip.output_path
  source_code_hash               = data.archive_file.lambda_zip.output_base64sha256
  kms_key_arn                    = aws_kms_key.log_encryption.arn
  code_signing_config_arn        = var.code_signing_config_arn

  tracing_config {
    mode = "Active"
  }

  dead_letter_config {
    target_arn = aws_sqs_queue.dlq.arn
  }

  environment {
    variables = {
      SNS_TOPIC_ARN        = aws_sns_topic.enforcement.arn
      S3_BUCKET_NAME       = aws_s3_bucket.bedrock_logs.id
      CLOUDWATCH_LOG_GROUP = aws_cloudwatch_log_group.bedrock_logs.name
      CLOUDWATCH_ROLE_ARN  = aws_iam_role.bedrock_to_cloudwatch.arn
      LOG_TEXT             = tostring(var.log_text_data)
      LOG_IMAGE            = tostring(var.log_image_data)
      LOG_EMBEDDING        = tostring(var.log_embedding_data)
      # boto3 reads this; the provider's use_fips_endpoint does not reach the Lambda's own SDK calls.
      AWS_USE_FIPS_ENDPOINT = data.aws_partition.current.partition == "aws-us-gov" ? "true" : "false"
    }
  }

  # Created first, so Lambda never auto-creates an unencrypted log group.
  depends_on = [aws_cloudwatch_log_group.lambda]
}

resource "aws_cloudwatch_log_group" "lambda" {
  name              = "/aws/lambda/${var.name_prefix}-enforce-bedrock-logging"
  retention_in_days = 365
  kms_key_id        = aws_kms_key.log_encryption.arn
}

resource "aws_cloudwatch_event_rule" "schedule" {
  name                = "${var.name_prefix}-schedule"
  description         = "Triggers the Bedrock logging enforcement check on a schedule."
  schedule_expression = var.schedule_expression
}

resource "aws_cloudwatch_event_target" "enforcement" {
  rule = aws_cloudwatch_event_rule.schedule.name
  arn  = aws_lambda_function.enforcement.arn
}

resource "aws_lambda_permission" "allow_eventbridge" {
  statement_id  = "AllowExecutionFromEventBridge"
  action        = "lambda:InvokeFunction"
  function_name = aws_lambda_function.enforcement.function_name
  principal     = "events.amazonaws.com"
  source_arn    = aws_cloudwatch_event_rule.schedule.arn
}

# Failed invocations land in the DLQ after Lambda's async retries; alert on
# the module's own topic so a failure is never lost silently.
resource "aws_cloudwatch_metric_alarm" "dlq_not_empty" {
  alarm_name          = "${aws_sqs_queue.dlq.name}-not-empty"
  alarm_description   = "Messages in ${aws_sqs_queue.dlq.name}: a Lambda invocation failed after all retries."
  namespace           = "AWS/SQS"
  metric_name         = "ApproximateNumberOfMessagesVisible"
  dimensions          = { QueueName = aws_sqs_queue.dlq.name }
  statistic           = "Maximum"
  period              = 300
  evaluation_periods  = 1
  threshold           = 0
  comparison_operator = "GreaterThanThreshold"
  treat_missing_data  = "notBreaching"
  alarm_actions       = [aws_sns_topic.enforcement.arn]
}

# Any failed attempt, including an alert that failed to send after a
# successful fix (the async retry then succeeds, so nothing reaches the DLQ).
resource "aws_cloudwatch_metric_alarm" "lambda_errors" {
  alarm_name          = "${aws_lambda_function.enforcement.function_name}-errors"
  alarm_description   = "${aws_lambda_function.enforcement.function_name} reported an error: a run or its SNS alert failed."
  namespace           = "AWS/Lambda"
  metric_name         = "Errors"
  dimensions          = { FunctionName = aws_lambda_function.enforcement.function_name }
  statistic           = "Sum"
  period              = 300
  evaluation_periods  = 1
  threshold           = 0
  comparison_operator = "GreaterThanThreshold"
  treat_missing_data  = "notBreaching"
  alarm_actions       = [aws_sns_topic.enforcement.arn]
}

# CloudWatch alarms publish as the cloudwatch.amazonaws.com service
# principal, which the default topic policy does not name. Same-account IAM
# principals (the Lambda role) keep access through their identity policies.
resource "aws_sns_topic_policy" "enforcement" {
  arn = aws_sns_topic.enforcement.arn

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Sid       = "AllowFailureAlarmsPublish"
      Effect    = "Allow"
      Principal = { Service = "cloudwatch.amazonaws.com" }
      Action    = "SNS:Publish"
      Resource  = aws_sns_topic.enforcement.arn
      Condition = {
        StringEquals = { "aws:SourceAccount" = data.aws_caller_identity.current.account_id }
        ArnLike = { "aws:SourceArn" = [
          aws_cloudwatch_metric_alarm.dlq_not_empty.arn,
          aws_cloudwatch_metric_alarm.lambda_errors.arn,
        ] }
      }
    }]
  })
}
