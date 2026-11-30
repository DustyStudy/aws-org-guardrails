# Regression tests for the gateway's KMS key and ALB log bucket policy.
# Every provider is mocked, so no credentials are needed and nothing is
# created. The bucket policy embeds the bucket ARN, which is only known
# after apply, so that run applies against the mocks. The provider still
# validates ARN arguments, so the mocks return ARN-shaped values for those.

mock_provider "aws" {
  mock_data "aws_partition" {
    defaults = { partition = "aws" }
  }
  mock_resource "aws_iam_role" {
    defaults = { arn = "arn:aws:iam::123456789012:role/mock" }
  }
  mock_resource "aws_kms_key" {
    defaults = { arn = "arn:aws:kms:us-east-1:123456789012:key/11111111-2222-3333-4444-555555555555" }
  }
  mock_resource "aws_lb" {
    defaults = { arn = "arn:aws:elasticloadbalancing:us-east-1:123456789012:loadbalancer/app/mock/0123456789abcdef" }
  }
  mock_resource "aws_lb_target_group" {
    defaults = { arn = "arn:aws:elasticloadbalancing:us-east-1:123456789012:targetgroup/mock/0123456789abcdef" }
  }
}
mock_provider "random" {}

variables {
  vpc_id                   = "vpc-0123456789abcdef0"
  private_subnet_ids       = ["subnet-0123456789abcdef0", "subnet-0fedcba9876543210"]
  corporate_cidr           = "10.20.0.0/16"
  acm_certificate_arn      = "arn:aws:acm:us-east-1:123456789012:certificate/11111111-2222-3333-4444-555555555555"
  oidc_client_secret_value = "not-a-real-secret"
}

run "kms_key_rotates_and_has_explicit_deletion_window" {
  command = plan

  assert {
    condition     = aws_kms_key.gateway.enable_key_rotation == true
    error_message = "The key must have rotation enabled."
  }

  assert {
    condition     = aws_kms_key.gateway.deletion_window_in_days == 30
    error_message = "The key must set deletion_window_in_days to 30 explicitly."
  }
}

run "bucket_policy_denies_requests_without_tls" {
  command = apply

  assert {
    condition = length([
      for s in jsondecode(aws_s3_bucket_policy.alb_logs.policy).Statement : s
      if s.Effect == "Deny" && s.Principal == "*" && s.Action == "s3:*"
      && s.Resource == [aws_s3_bucket.alb_logs.arn, "${aws_s3_bucket.alb_logs.arn}/*"]
      && try(s.Condition.Bool["aws:SecureTransport"], "") == "false"
    ]) == 1
    error_message = "The bucket policy must deny every S3 action on the bucket and its objects when aws:SecureTransport is false."
  }
}
