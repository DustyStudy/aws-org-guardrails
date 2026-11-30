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
