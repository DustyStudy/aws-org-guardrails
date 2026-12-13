# Regression tests for the KMS key, the log bucket policy and the Lambda log permissions.
# Every provider is mocked, so no credentials are needed and nothing is
# created. The policies embed ARNs that are only known after apply, so
# those runs apply against the mocks. The provider still validates ARN
# arguments, so the mocks return ARN-shaped values for those.

mock_provider "aws" {
  mock_resource "aws_iam_role" {
    defaults = { arn = "arn:aws:iam::123456789012:role/mock" }
  }
  mock_resource "aws_kms_key" {
    defaults = { arn = "arn:aws:kms:us-east-1:123456789012:key/11111111-2222-3333-4444-555555555555" }
  }
  mock_resource "aws_sqs_queue" {
    defaults = { arn = "arn:aws:sqs:us-east-1:123456789012:mock" }
  }
  mock_resource "aws_lambda_function" {
    defaults = { arn = "arn:aws:lambda:us-east-1:123456789012:function:mock" }
  }
  mock_resource "aws_cloudwatch_event_rule" {
    defaults = { arn = "arn:aws:events:us-east-1:123456789012:rule/mock" }
  }
  mock_resource "aws_sns_topic" {
    defaults = { arn = "arn:aws:sns:us-east-1:123456789012:mock" }
  }
  mock_resource "aws_cloudwatch_metric_alarm" {
    defaults = { arn = "arn:aws:cloudwatch:us-east-1:123456789012:alarm:mock" }
  }
}
mock_provider "archive" {}

# Distinct alarm ARNs, so the topic policy test can tell the two alarms apart.
override_resource {
  target = aws_cloudwatch_metric_alarm.lambda_errors
  values = { arn = "arn:aws:cloudwatch:us-east-1:123456789012:alarm:errors" }
}

run "kms_key_rotates_and_has_explicit_deletion_window" {
  command = plan

  assert {
    condition     = aws_kms_key.log_encryption.enable_key_rotation == true
    error_message = "The key must have rotation enabled."
  }

  assert {
    condition     = aws_kms_key.log_encryption.deletion_window_in_days == 30
    error_message = "The key must set deletion_window_in_days to 30 explicitly."
  }

  assert {
    condition     = aws_cloudwatch_log_group.lambda.name == "/aws/lambda/${aws_lambda_function.enforcement.function_name}"
    error_message = "The log group must be the one Lambda writes to for this function."
  }
}

run "bucket_policy_denies_requests_without_tls" {
  command = apply

  assert {
    condition = length([
      for s in jsondecode(aws_s3_bucket_policy.bedrock_logs.policy).Statement : s
      if s.Effect == "Deny" && s.Principal == "*" && s.Action == "s3:*"
      && s.Resource == [aws_s3_bucket.bedrock_logs.arn, "${aws_s3_bucket.bedrock_logs.arn}/*"]
      && try(s.Condition.Bool["aws:SecureTransport"], "") == "false"
    ]) == 1
    error_message = "The bucket policy must deny every S3 action on the bucket and its objects when aws:SecureTransport is false."
  }
}

run "lambda_logs_are_scoped_to_its_own_log_group" {
  command = apply

  assert {
    condition = !contains(flatten([
      for s in jsondecode(aws_iam_role_policy.lambda_exec.policy).Statement : s.Action
    ]), "logs:CreateLogGroup")
    error_message = "The Lambda role must not be able to create log groups."
  }

  assert {
    condition = [
      for s in jsondecode(aws_iam_role_policy.lambda_exec.policy).Statement : s.Resource
      if anytrue([for a in flatten([s.Action]) : startswith(a, "logs:")])
    ] == ["${aws_cloudwatch_log_group.lambda.arn}:*"]
    error_message = "The Lambda role's logs permissions must cover only its own log group, not every log group in the account."
  }
}

run "failure_alarms_watch_the_dlq_and_the_function" {
  command = plan

  assert {
    condition = (
      aws_cloudwatch_metric_alarm.dlq_not_empty.namespace == "AWS/SQS" &&
      aws_cloudwatch_metric_alarm.dlq_not_empty.metric_name == "ApproximateNumberOfMessagesVisible" &&
      aws_cloudwatch_metric_alarm.dlq_not_empty.dimensions["QueueName"] == aws_sqs_queue.dlq.name &&
      aws_cloudwatch_metric_alarm.dlq_not_empty.statistic == "Maximum" &&
      aws_cloudwatch_metric_alarm.dlq_not_empty.comparison_operator == "GreaterThanThreshold" &&
      aws_cloudwatch_metric_alarm.dlq_not_empty.threshold == 0 &&
      aws_cloudwatch_metric_alarm.dlq_not_empty.treat_missing_data == "notBreaching"
    )
    error_message = "The alarm must fire when the Lambda's DLQ holds any visible message."
  }

  assert {
    condition = (
      aws_cloudwatch_metric_alarm.lambda_errors.namespace == "AWS/Lambda" &&
      aws_cloudwatch_metric_alarm.lambda_errors.metric_name == "Errors" &&
      aws_cloudwatch_metric_alarm.lambda_errors.dimensions["FunctionName"] == aws_lambda_function.enforcement.function_name &&
      aws_cloudwatch_metric_alarm.lambda_errors.statistic == "Sum" &&
      aws_cloudwatch_metric_alarm.lambda_errors.period == 300 &&
      aws_cloudwatch_metric_alarm.lambda_errors.evaluation_periods == 1 &&
      aws_cloudwatch_metric_alarm.lambda_errors.comparison_operator == "GreaterThanThreshold" &&
      aws_cloudwatch_metric_alarm.lambda_errors.threshold == 0 &&
      aws_cloudwatch_metric_alarm.lambda_errors.treat_missing_data == "notBreaching"
    )
    error_message = "The errors alarm must fire on any failed invocation of the module's Lambda."
  }
}

run "failure_alarms_can_deliver_to_encrypted_topic" {
  command = apply

  assert {
    condition     = aws_lambda_function.enforcement.dead_letter_config[0].target_arn == aws_sqs_queue.dlq.arn
    error_message = "The alarmed queue must be the Lambda's dead-letter queue."
  }

  assert {
    condition     = aws_cloudwatch_metric_alarm.dlq_not_empty.alarm_actions == toset([aws_sns_topic.enforcement.arn])
    error_message = "The DLQ alarm must notify the module's SNS topic."
  }

  assert {
    condition     = aws_cloudwatch_metric_alarm.lambda_errors.alarm_actions == toset([aws_sns_topic.enforcement.arn])
    error_message = "The errors alarm must notify the module's SNS topic."
  }

  assert {
    condition     = output.dead_letter_queue_arn == aws_sqs_queue.dlq.arn
    error_message = "The module must output the DLQ ARN."
  }

  assert {
    condition = anytrue([
      for s in jsondecode(aws_kms_key.log_encryption.policy).Statement :
      try(s.Principal.Service, "") == "cloudwatch.amazonaws.com" && contains(flatten([s.Action]), "kms:Decrypt") && contains(flatten([s.Action]), "kms:GenerateDataKey*")
    ])
    error_message = "The topic's KMS key must let CloudWatch alarms encrypt messages for it."
  }

  assert {
    condition = anytrue([
      for s in jsondecode(aws_sns_topic_policy.enforcement.policy).Statement :
      s.Principal.Service == "cloudwatch.amazonaws.com" &&
      s.Condition.StringEquals["aws:SourceAccount"] != null &&
      toset(s.Condition.ArnLike["aws:SourceArn"]) == toset([
        aws_cloudwatch_metric_alarm.dlq_not_empty.arn,
        aws_cloudwatch_metric_alarm.lambda_errors.arn,
      ])
    ])
    error_message = "The topic policy must let exactly the DLQ and errors alarms publish as CloudWatch."
  }
}

run "invocation_log_bucket_has_server_access_logging" {
  command = apply

  assert {
    condition     = aws_s3_bucket_logging.bedrock_logs.target_bucket == aws_s3_bucket.access_logs.id && aws_s3_bucket_logging.bedrock_logs.bucket == aws_s3_bucket.bedrock_logs.id
    error_message = "Reads and deletes of invocation logs must be recorded in the access-log bucket."
  }

  assert {
    condition = anytrue([
      for s in jsondecode(aws_s3_bucket_policy.access_logs.policy).Statement :
      try(s.Principal.Service, "") == "logging.s3.amazonaws.com" && try(s.Condition.ArnLike["aws:SourceArn"], "") == aws_s3_bucket.bedrock_logs.arn
    ])
    error_message = "Only S3 log delivery for the invocation-log bucket may write access logs."
  }

  assert {
    condition = anytrue([
      for s in jsondecode(aws_s3_bucket_policy.access_logs.policy).Statement :
      s.Effect == "Deny" && try(s.Condition.Bool["aws:SecureTransport"], "") == "false"
    ])
    error_message = "The access-log bucket must deny requests without TLS."
  }
}

run "lambda_role_is_under_the_protected_prefix" {
  command = plan

  assert {
    condition     = startswith(aws_iam_role.lambda_exec.name, "security-")
    error_message = "The ai-ml-guardrails logging deny exempts security-* roles by default; the Lambda role must match and stay protected."
  }

  assert {
    condition     = length(aws_iam_role.lambda_exec.name) <= 64
    error_message = "The role name must fit IAM's 64 characters."
  }
}
