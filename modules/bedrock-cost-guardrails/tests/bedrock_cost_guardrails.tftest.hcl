# Regression test for the cost-alerts KMS key. The AWS provider is mocked,
# so no credentials are needed and nothing is created.

mock_provider "aws" {}

run "kms_key_rotates_and_has_explicit_deletion_window" {
  command = plan

  assert {
    condition     = aws_kms_key.topic.enable_key_rotation == true
    error_message = "The key must have rotation enabled."
  }

  assert {
    condition     = aws_kms_key.topic.deletion_window_in_days == 30
    error_message = "The key must set deletion_window_in_days to 30 explicitly."
  }
}

# Budgets and Cost Explorer have no aws-us-gov endpoint, so a GovCloud
# provider must fail at plan time with a clear message, not at apply.
run "fails_plan_in_govcloud_partition" {
  command = plan

  override_data {
    target = data.aws_partition.current
    values = {
      partition = "aws-us-gov"
    }
  }

  expect_failures = [aws_budgets_budget.bedrock_monthly]
}

run "plans_in_commercial_partition" {
  command = plan

  override_data {
    target = data.aws_partition.current
    values = {
      partition = "aws"
    }
  }

  assert {
    condition     = aws_budgets_budget.bedrock_monthly.name == "bedrock-cost-guardrails-bedrock-monthly-budget"
    error_message = "The budget must plan in the commercial partition."
  }
}
