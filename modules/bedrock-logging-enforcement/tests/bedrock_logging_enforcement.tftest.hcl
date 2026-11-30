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
}
mock_provider "archive" {}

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
