data "aws_partition" "current" {}
data "aws_caller_identity" "current" {}
data "aws_region" "current" {}

data "archive_file" "lambda_zip" {
  type        = "zip"
  source_file = "${path.module}/lambda/audit_ai_agent_iam_roles.py"
  output_path = "${path.module}/build/lambda.zip"
}

resource "aws_sns_topic" "audit" {
  name              = "${var.name_prefix}-ai-agent-iam-audit"
  kms_master_key_id = aws_kms_key.log_encryption.arn
}

resource "aws_sns_topic_subscription" "email" {
  count     = var.notification_email != "" ? 1 : 0
  topic_arn = aws_sns_topic.audit.arn
  protocol  = "email"
  endpoint  = var.notification_email
}

resource "aws_kms_key" "log_encryption" {
  description             = "Encrypts the ${var.name_prefix} AI agent IAM auditor Lambda's log group, DLQ, environment variables and SNS topic."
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
            "kms:EncryptionContext:aws:logs:arn" = "arn:${data.aws_partition.current.partition}:logs:${data.aws_region.current.region}:${data.aws_caller_identity.current.account_id}:log-group:/aws/lambda/${var.name_prefix}-audit-ai-agent-iam"
          }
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
  name                      = "${var.name_prefix}-audit-dlq"
  kms_master_key_id         = aws_kms_key.log_encryption.arn
  message_retention_seconds = 1209600
}

resource "aws_iam_role" "lambda_exec" {
  name = "${var.name_prefix}-ai-agent-auditor-role"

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
  name = "${var.name_prefix}-ai-agent-auditor-policy"
  role = aws_iam_role.lambda_exec.id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        # The log group is created below, so the function only writes to it.
        Effect   = "Allow"
        Action   = ["logs:CreateLogStream", "logs:PutLogEvents"]
        Resource = "${aws_cloudwatch_log_group.audit.arn}:*"
      },
      {
        # checkov:skip=CKV_AWS_355: ListRoles has no resource-level
        # support in IAM - must be "*".
        Effect   = "Allow"
        Action   = ["iam:ListRoles"]
        Resource = "*"
      },
      {
        Effect = "Allow"
        Action = [
          "iam:ListAttachedRolePolicies",
          "iam:ListRolePolicies",
          "iam:GetRolePolicy",
          "iam:GetRole",
        ]
        Resource = "arn:${data.aws_partition.current.partition}:iam::${data.aws_caller_identity.current.account_id}:role/*"
      },
      {
        # Read-only. Covers AWS managed policies and this account's
        # customer-managed ones: the execution policy the console creates
        # for a Bedrock AgentCore runtime is customer-managed, so the
        # audit can't see it without the second ARN.
        Effect = "Allow"
        Action = ["iam:GetPolicy", "iam:GetPolicyVersion"]
        Resource = [
          "arn:${data.aws_partition.current.partition}:iam::aws:policy/*",
          "arn:${data.aws_partition.current.partition}:iam::${data.aws_caller_identity.current.account_id}:policy/*",
        ]
      },
      {
        # checkov:skip=CKV_AWS_355: Discovers Bedrock Agent action groups
        # so their Lambda execution roles can be audited too - these APIs
        # don't support resource-level scoping to a specific agent.
        Effect = "Allow"
        Action = [
          "bedrock:ListAgents",
          "bedrock:ListAgentActionGroups",
          "bedrock:GetAgentActionGroup",
        ]
        Resource = "*"
      },
      {
        Effect   = "Allow"
        Action   = ["lambda:GetFunction"]
        Resource = "arn:${data.aws_partition.current.partition}:lambda:${data.aws_region.current.region}:${data.aws_caller_identity.current.account_id}:function:*"
      },
      {
        Effect   = "Allow"
        Action   = ["sns:Publish"]
        Resource = aws_sns_topic.audit.arn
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

resource "aws_lambda_function" "audit" {
  # checkov:skip=CKV_AWS_117: Control-plane only Lambda (IAM/SNS/SQS APIs
  # over public AWS endpoints) - no customer VPC resources touched.
  function_name                  = "${var.name_prefix}-audit-ai-agent-iam"
  description                    = "Detects over-permissioned IAM roles trusted by AI/agent services."
  role                           = aws_iam_role.lambda_exec.arn
  handler                        = "audit_ai_agent_iam_roles.lambda_handler"
  runtime                        = "python3.12"
  timeout                        = 120
  memory_size                    = 256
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
      SNS_TOPIC_ARN                     = aws_sns_topic.audit.arn
      AI_SERVICE_PRINCIPALS             = join(",", var.ai_service_principals)
      SENSITIVE_WILDCARD_SERVICES       = join(",", var.sensitive_wildcard_services)
      SENSITIVE_UNSCOPED_ACTIONS        = join(",", var.sensitive_unscoped_actions)
      CHECK_BEDROCK_AGENT_ACTION_GROUPS = tostring(var.check_bedrock_agent_action_groups)
      # botocore reads this: GovCloud calls go to the FIPS endpoints.
      AWS_USE_FIPS_ENDPOINT = data.aws_partition.current.partition == "aws-us-gov" ? "true" : "false"
    }
  }

  # Created first, so Lambda never auto-creates an unencrypted log group.
  depends_on = [aws_cloudwatch_log_group.audit]
}

resource "aws_cloudwatch_log_group" "audit" {
  name              = "/aws/lambda/${var.name_prefix}-audit-ai-agent-iam"
  retention_in_days = 365
  kms_key_id        = aws_kms_key.log_encryption.arn
}

resource "aws_cloudwatch_event_rule" "schedule" {
  name                = "${var.name_prefix}-schedule"
  description         = "Triggers the AI agent IAM audit on a schedule."
  schedule_expression = var.schedule_expression
}

resource "aws_cloudwatch_event_target" "audit" {
  rule = aws_cloudwatch_event_rule.schedule.name
  arn  = aws_lambda_function.audit.arn
}

resource "aws_lambda_permission" "allow_eventbridge" {
  statement_id  = "AllowExecutionFromEventBridge"
  action        = "lambda:InvokeFunction"
  function_name = aws_lambda_function.audit.function_name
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
  alarm_actions       = [aws_sns_topic.audit.arn]
}

# Any failed attempt, including an alert that failed to send after a
# successful fix (the async retry then succeeds, so nothing reaches the DLQ).
resource "aws_cloudwatch_metric_alarm" "lambda_errors" {
  alarm_name          = "${aws_lambda_function.audit.function_name}-errors"
  alarm_description   = "${aws_lambda_function.audit.function_name} reported an error: a run or its SNS alert failed."
  namespace           = "AWS/Lambda"
  metric_name         = "Errors"
  dimensions          = { FunctionName = aws_lambda_function.audit.function_name }
  statistic           = "Sum"
  period              = 300
  evaluation_periods  = 1
  threshold           = 0
  comparison_operator = "GreaterThanThreshold"
  treat_missing_data  = "notBreaching"
  alarm_actions       = [aws_sns_topic.audit.arn]
}

# CloudWatch alarms publish as the cloudwatch.amazonaws.com service
# principal, which the default topic policy does not name. Same-account IAM
# principals (the Lambda role) keep access through their identity policies.
resource "aws_sns_topic_policy" "audit" {
  arn = aws_sns_topic.audit.arn

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Sid       = "AllowFailureAlarmsPublish"
      Effect    = "Allow"
      Principal = { Service = "cloudwatch.amazonaws.com" }
      Action    = "SNS:Publish"
      Resource  = aws_sns_topic.audit.arn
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
