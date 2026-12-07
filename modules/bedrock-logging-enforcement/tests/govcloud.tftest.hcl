# GovCloud regression tests: every provider is mocked as aws-us-gov in
# us-gov-west-1 with a real-length (12-digit) account ID, so no
# credentials are needed and nothing is created.

mock_provider "aws" {
  mock_data "aws_partition" {
    defaults = { partition = "aws-us-gov", dns_suffix = "amazonaws.com" }
  }
  mock_data "aws_region" {
    defaults = { region = "us-gov-west-1", name = "us-gov-west-1" }
  }
  mock_data "aws_caller_identity" {
    defaults = { account_id = "123456789012" }
  }
  mock_resource "aws_iam_role" {
    defaults = { arn = "arn:aws-us-gov:iam::123456789012:role/mock" }
  }
  mock_resource "aws_kms_key" {
    defaults = { arn = "arn:aws-us-gov:kms:us-gov-west-1:123456789012:key/11111111-2222-3333-4444-555555555555" }
  }
  mock_resource "aws_sqs_queue" {
    defaults = { arn = "arn:aws-us-gov:sqs:us-gov-west-1:123456789012:mock" }
  }
  mock_resource "aws_lambda_function" {
    defaults = { arn = "arn:aws-us-gov:lambda:us-gov-west-1:123456789012:function:mock" }
  }
  mock_resource "aws_cloudwatch_event_rule" {
    defaults = { arn = "arn:aws-us-gov:events:us-gov-west-1:123456789012:rule/mock" }
  }
  mock_resource "aws_sns_topic" {
    defaults = { arn = "arn:aws-us-gov:sns:us-gov-west-1:123456789012:mock" }
  }
  mock_resource "aws_cloudwatch_metric_alarm" {
    defaults = { arn = "arn:aws-us-gov:cloudwatch:us-gov-west-1:123456789012:alarm:mock" }
  }
  mock_resource "aws_s3_bucket" {
    defaults = { arn = "arn:aws-us-gov:s3:::mock" }
  }
  mock_resource "aws_cloudwatch_log_group" {
    defaults = { arn = "arn:aws-us-gov:logs:us-gov-west-1:123456789012:log-group:mock" }
  }
}
mock_provider "archive" {}

run "default_names_fit_with_a_12_digit_account" {
  command = plan

  assert {
    condition     = length(aws_s3_bucket.bedrock_logs.bucket) <= 63
    error_message = "The default log bucket name must fit S3's 63-character limit."
  }

  assert {
    condition     = endswith(aws_s3_bucket.bedrock_logs.bucket, "-inv-logs-123456789012")
    error_message = "The shortened name needs its own suffix, or prefix \"x-bedrock\" collides with prefix \"x\"'s legacy name."
  }
}

run "lambda_uses_fips_endpoints_in_govcloud" {
  command = plan

  assert {
    condition     = aws_lambda_function.enforcement.environment[0].variables["AWS_USE_FIPS_ENDPOINT"] == "true"
    error_message = "In aws-us-gov the Lambda must set AWS_USE_FIPS_ENDPOINT=true so boto3 calls the FIPS Bedrock endpoint."
  }
}

run "policies_are_partition_and_region_aware" {
  command = apply

  assert {
    condition = alltrue([
      for p in [
        aws_kms_key.log_encryption.policy,
        aws_s3_bucket_policy.bedrock_logs.policy,
        aws_iam_role.bedrock_to_cloudwatch.assume_role_policy,
        aws_iam_role_policy.bedrock_to_cloudwatch.policy,
        aws_iam_role_policy.lambda_exec.policy,
        aws_sns_topic_policy.enforcement.policy,
      ] : !strcontains(p, "arn:aws:") && !strcontains(p, "us-east-1")
    ])
    error_message = "No rendered policy may contain a commercial ARN or us-east-1."
  }

  assert {
    condition = anytrue([
      for s in jsondecode(aws_kms_key.log_encryption.policy).Statement :
      try(s.Principal.Service, "") == "logs.us-gov-west-1.amazonaws.com"
    ])
    error_message = "The KMS key must grant the regional GovCloud CloudWatch Logs principal."
  }

  assert {
    condition = anytrue([
      for s in jsondecode(aws_iam_role.bedrock_to_cloudwatch.assume_role_policy).Statement :
      try(s.Condition.ArnLike["aws:SourceArn"], "") == "arn:aws-us-gov:bedrock:us-gov-west-1:123456789012:*"
    ])
    error_message = "The Bedrock CloudWatch role trust must scope SourceArn to this GovCloud account and region."
  }
}

run "long_name_prefix_is_rejected" {
  command = plan

  variables {
    name_prefix = "a-name-prefix-that-is-35-chars-xxxx"
  }

  expect_failures = [var.name_prefix]
}

run "zero_reserved_concurrency_is_rejected" {
  command = plan

  variables {
    reserved_concurrent_executions = 0
  }

  expect_failures = [var.reserved_concurrent_executions]
}

run "short_prefix_keeps_the_original_bucket_name" {
  command = plan

  variables {
    name_prefix = "ble"
  }

  assert {
    condition     = aws_s3_bucket.bedrock_logs.bucket == "ble-bedrock-invocation-logs-123456789012"
    error_message = "A prefix whose original bucket name fits must keep it, or upgrading replaces the bucket."
  }
}

run "fractional_reserved_concurrency_is_rejected" {
  command = plan

  variables {
    reserved_concurrent_executions = 1.5
  }

  expect_failures = [var.reserved_concurrent_executions]
}
