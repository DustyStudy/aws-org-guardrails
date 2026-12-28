# Plan-only tests. The mocked provider keeps them offline: no credentials,
# no organization, nothing is created.

mock_provider "aws" {
  mock_data "aws_partition" {
    defaults = {
      partition = "aws"
    }
  }
}

variables {
  target_ids            = ["ou-ab12-cdefgh34", "123456789012"]
  exempt_principal_arns = ["arn:aws:iam::*:role/security-breakglass"]
}

run "all_bundles_attach_to_every_target" {
  command = plan

  assert {
    condition     = length(aws_organizations_policy.this) == 4
    error_message = "Expected 4 SCP bundles by default."
  }

  assert {
    condition     = length(aws_organizations_policy_attachment.this) == 8
    error_message = "Expected 4 bundles x 2 targets = 8 attachments."
  }

  assert {
    condition     = alltrue([for p in aws_organizations_policy.this : p.type == "SERVICE_CONTROL_POLICY"])
    error_message = "Every policy must be a service control policy."
  }

  assert {
    condition     = aws_organizations_policy.this["core"].name == "guardrails-core"
    error_message = "Policy names should be <name_prefix>-<bundle>."
  }
}

run "region_restriction_can_be_turned_off" {
  command = plan

  variables {
    enable_region_restriction = false
  }

  assert {
    condition     = !contains(keys(aws_organizations_policy.this), "region-restriction")
    error_message = "region-restriction bundle should not exist when disabled."
  }
}

run "subset_of_bundles" {
  command = plan

  variables {
    enabled_bundles = ["core", "security-services"]
  }

  assert {
    condition     = toset(keys(aws_organizations_policy.this)) == toset(["core", "security-services"])
    error_message = "Only the requested bundles should be created."
  }
}

run "govcloud_partition_flows_into_the_policies" {
  command = plan

  override_data {
    target = data.aws_partition.current
    values = {
      partition = "aws-us-gov"
    }
  }

  variables {
    exempt_principal_arns = ["arn:aws-us-gov:iam::*:role/security-breakglass"]
    allowed_regions       = ["us-gov-west-1"]
  }

  assert {
    condition     = strcontains(aws_organizations_policy.this["core"].content, "arn:aws-us-gov:iam::*:root")
    error_message = "The root-user deny must use the GovCloud partition."
  }
}

run "instance_credential_inputs_reach_the_core_bundle" {
  command = plan

  variables {
    deny_instance_credentials_outside_vpc = true
    instance_credential_egress_cidrs      = ["203.0.113.0/28"]
  }

  assert {
    condition = one([
      for s in jsondecode(aws_organizations_policy.this["core"].content).Statement : s.Condition.NotIpAddress["aws:SourceIp"] if s.Sid == "DenyInstanceCredentialsOutsideVpc"
    ]) == ["203.0.113.0/28"]
    error_message = "Both instance credential inputs must be passed to the policies module."
  }
}

run "refuses_to_exceed_five_scps_per_target" {
  command = plan

  variables {
    other_scps_per_target = 2
  }

  expect_failures = [aws_organizations_policy.this]
}

run "refuses_a_bundle_over_the_scp_size_limit" {
  command = plan

  variables {
    # Below the default core bundle (about 2,000 characters).
    max_scp_characters = 1000
  }

  expect_failures = [aws_organizations_policy.this]
}

run "rejects_scp_size_limit_above_the_aws_quota" {
  command = plan

  variables {
    max_scp_characters = 10241
  }

  expect_failures = [var.max_scp_characters]
}

run "govcloud_every_data_option_can_exceed_the_old_size_limit" {
  command = plan

  override_data {
    target = data.aws_partition.current
    values = {
      partition = "aws-us-gov"
    }
  }

  variables {
    # Three exempt roles and every data-and-compute option render about
    # 5,200 characters in GovCloud, so the old 5,120 limit must fail here.
    max_scp_characters    = 5120
    allowed_regions       = ["us-gov-west-1", "us-gov-east-1"]
    exempt_principal_arns = ["arn:aws-us-gov:iam::*:role/security-a", "arn:aws-us-gov:iam::*:role/security-b", "arn:aws-us-gov:iam::*:role/security-c"]

    require_imds_hop_limit_one                = true
    deny_athena_results_bucket_outside_org    = true
    deny_emr_log_bucket_outside_org           = true
    deny_tagged_kms_keys_off_org_network      = true
    deny_instance_protection_changes          = true
    instance_protection_exempt_principal_arns = ["arn:aws-us-gov:iam::*:role/security-platform-deploy"]
  }

  expect_failures = [aws_organizations_policy.this]
}

run "govcloud_every_data_option_fits_the_current_size_limit" {
  command = plan

  override_data {
    target = data.aws_partition.current
    values = {
      partition = "aws-us-gov"
    }
  }

  variables {
    allowed_regions       = ["us-gov-west-1", "us-gov-east-1"]
    exempt_principal_arns = ["arn:aws-us-gov:iam::*:role/security-a", "arn:aws-us-gov:iam::*:role/security-b", "arn:aws-us-gov:iam::*:role/security-c"]

    require_imds_hop_limit_one                = true
    deny_athena_results_bucket_outside_org    = true
    deny_emr_log_bucket_outside_org           = true
    deny_tagged_kms_keys_off_org_network      = true
    deny_instance_protection_changes          = true
    instance_protection_exempt_principal_arns = ["arn:aws-us-gov:iam::*:role/security-platform-deploy"]
  }

  assert {
    condition     = length(aws_organizations_policy.this) == 4
    error_message = "Every bundle should plan within the default 10,240 characters."
  }
}

run "higher_quota_allows_more_scps_per_target" {
  command = plan

  variables {
    other_scps_per_target = 2
    max_scps_per_target   = 10
  }
}

run "rejects_unknown_bundle_names" {
  command = plan

  variables {
    enabled_bundles = ["core", "no-such-bundle"]
  }

  expect_failures = [var.enabled_bundles]
}

# The next three used to plan zero SCPs without an error: the old check sat
# on the policy resource, which has no instances when no bundle is enabled.
run "rejects_empty_bundle_list" {
  command = plan

  variables {
    enabled_bundles = []
  }

  expect_failures = [var.enabled_bundles]
}

run "rejects_only_unknown_bundle_names" {
  command = plan

  variables {
    enabled_bundles = ["no-such-bundle"]
  }

  expect_failures = [var.enabled_bundles]
}

run "rejects_only_a_bundle_that_is_turned_off" {
  command = plan

  variables {
    enabled_bundles           = ["region-restriction"]
    enable_region_restriction = false
  }

  expect_failures = [var.enabled_bundles]
}

run "rejects_malformed_target_ids" {
  command = plan

  variables {
    target_ids = ["prod-ou"]
  }

  expect_failures = [var.target_ids]
}

run "requires_an_exempt_principal" {
  command = plan

  variables {
    exempt_principal_arns = []
  }

  expect_failures = [var.exempt_principal_arns]
}
