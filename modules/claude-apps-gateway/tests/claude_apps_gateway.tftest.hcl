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

run "listener_uses_standard_tls_policy_outside_govcloud" {
  command = plan

  assert {
    condition     = aws_lb_listener.https.ssl_policy == "ELBSecurityPolicy-TLS13-1-2-2021-06"
    error_message = "Commercial partitions must keep the TLS 1.3/1.2 policy."
  }
}

# GovCloud: the rendered policies must take the partition and region from
# the data sources. Only strings built from data sources are checked; the
# resource-ARN mocks above still return arn:aws: values.
run "govcloud_partition_clean" {
  command = apply

  override_data {
    target = data.aws_partition.current
    values = { partition = "aws-us-gov" }
  }
  override_data {
    target = data.aws_region.current
    values = { region = "us-gov-west-1", name = "us-gov-west-1" }
  }
  override_data {
    target = data.aws_caller_identity.current
    values = { account_id = "123456789012" }
  }
  override_data {
    target = data.aws_elb_service_account.main
    values = { arn = "arn:aws-us-gov:iam::048591011584:root" }
  }

  assert {
    condition     = aws_vpc_endpoint.bedrock_runtime[0].service_name == "com.amazonaws.us-gov-west-1.bedrock-runtime"
    error_message = "The endpoint service name must follow the region."
  }

  assert {
    condition     = aws_lb_listener.https.ssl_policy == "ELBSecurityPolicy-TLS13-1-2-FIPS-2023-04"
    error_message = "GovCloud must use the FIPS TLS policy on the listener."
  }

  assert {
    condition = length(regexall("arn:aws:", join(" ", [
      aws_kms_key.gateway.policy,
      aws_iam_role_policy.bedrock_invoke.policy,
      aws_iam_role_policy_attachment.execution_managed.policy_arn,
      aws_iam_role_policy_attachment.rds_enhanced_monitoring.policy_arn,
    ]))) == 0
    error_message = "No policy built from the data sources may contain a hard-coded arn:aws: partition."
  }

  assert {
    condition     = strcontains(aws_kms_key.gateway.policy, "logs.us-gov-west-1.amazonaws.com")
    error_message = "The KMS key policy must grant the regional GovCloud CloudWatch Logs principal."
  }

  assert {
    condition = length([
      for s in jsondecode(aws_s3_bucket_policy.alb_logs.policy).Statement : s
      if try(s.Principal.AWS, "") == "arn:aws-us-gov:iam::048591011584:root"
    ]) == 1
    error_message = "The bucket policy must grant the GovCloud regional ELB account."
  }
}

run "roles_take_path_and_boundary" {
  command = plan

  variables {
    iam_role_path            = "/workload/"
    permissions_boundary_arn = "arn:aws-us-gov:iam::123456789012:policy/workload-boundary"
  }

  assert {
    condition = alltrue([for r in [aws_iam_role.task, aws_iam_role.execution, aws_iam_role.rds_enhanced_monitoring] :
      r.path == "/workload/" && r.permissions_boundary == "arn:aws-us-gov:iam::123456789012:policy/workload-boundary"
    ])
    error_message = "All three roles must take iam_role_path and permissions_boundary_arn."
  }
}
