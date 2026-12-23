# sagemaker-notebook-exposure / config-rule (Terraform)

Continuous-compliance path: an AWS Config managed rule
(`SAGEMAKER_NOTEBOOK_NO_DIRECT_INTERNET_ACCESS`) evaluates every SageMaker
notebook instance on a schedule, flagging any with direct internet access
enabled. An SSM Automation document invokes the same remediation Lambda
used by `../event-driven/` to stop and reconfigure it, including
notebooks that existed before this module was applied.

## Important limitation

There is **no AWS Config managed rule for notebook root access** as of
this writing — only direct internet access has one. That means:

- This path catches **pre-existing or drifted direct-internet-access**
  notebooks.
- It does **not** detect root access, whether it was set before this
  module was applied or at create or update time. Choosing this variant
  instead of `../event-driven/` gives up that detection.

Use only one variant per account and region: both subscribe to the
same notebook state-change event, and their Lambdas would race (duplicate
stop and update calls, false "FAILED to remediate" emails, `lambda_errors`
alarms). Consider a one-time manual
audit (`aws sagemaker list-notebook-instances` + `describe-notebook-instance`
per instance) to catch any pre-existing root-access notebooks this
doesn't reach.

## Prerequisites

**AWS Config must already be enabled** in the account and region: a
configuration recorder that records at least
`AWS::SageMaker::NotebookInstance`, plus a delivery channel. In an org
with `scp-baseline`, `config:PutConfigurationRecorder`,
`PutDeliveryChannel` and `StopConfigurationRecorder` are denied to
non-exempt principals, so create or remove the recorder with an exempt
role.

## Usage

```hcl
module "sagemaker_notebook_exposure_config_rule" {
  source = "github.com/DustyStudy/aws-org-guardrails//modules/sagemaker-notebook-exposure/config-rule"

  notification_email          = "you@example.com"
  maximum_execution_frequency = "TwentyFour_Hours"
}
```

Requires `hashicorp/aws` 6.x (`>= 6.0, < 7.0`) and the `hashicorp/archive` provider.

[Live-tested in GovCloud](../../../docs/PROOF.md#run-5-2026-12-23-bedrock-api-keys-and-the-lambda-modules-in-govcloud),
not in commercial. ARNs use the current partition, and a
mocked `terraform test` run renders the module for `aws-us-gov`/`us-gov-west-1`.
In `aws-us-gov` the Lambda sets `AWS_USE_FIPS_ENDPOINT=true`, so its
SageMaker and SNS calls use the FIPS endpoints.

Fixing a notebook this module stops depends on SageMaker's "SageMaker Notebook Instance
State Change" EventBridge event, which AWS's list of SageMaker events does
not include. It arrived in the GovCloud live test. If it is not delivered,
flagged notebooks are tagged and stopped but `RootAccess` is never disabled,
and nothing reports an error, so confirm it arrives in your partition and
region before relying on that step.

New accounts can start with a Lambda concurrency limit of 10, and Lambda
then rejects any reservation. Check with
`aws lambda get-account-settings --query AccountLimit.ConcurrentExecutions`;
if it is 10, set `reserved_concurrent_executions = null` or raise the quota.

## Inputs

| Name | Description | Default |
|---|---|---|
| `name_prefix` | Prefix for all resource names | `sagemaker-notebook-config` |
| `notification_email` | Email to subscribe to the SNS topic (optional) | `""` |
| `auto_restart` | Restart the notebook after remediation | `false` |
| `maximum_execution_frequency` | How often Config re-evaluates all notebooks | `TwentyFour_Hours` |
| `code_signing_config_arn` | ARN of an existing code-signing config (optional) | `null` |
| `reserved_concurrent_executions` | Reserved Lambda concurrency; `null` for none | `5` |

## Failure alerts

Two CloudWatch alarms notify this module's SNS topic:

- `lambda_errors` fires on any failed attempt (the Lambda's `Errors`
  metric), including an alert that failed to send after a successful fix.
  In that case the async retry finds everything compliant and succeeds,
  so nothing reaches the dead-letter queue.
- `dlq_not_empty` fires when the KMS-encrypted dead-letter queue holds a
  message: a run that failed all of Lambda's async retries. It also covers
  invocations that never ran (for example throttled ones), which `Errors`
  does not count.

Because the topic is encrypted with the module's KMS key, the key policy
lets `cloudwatch.amazonaws.com` use it (this account only), and the topic
policy lets only these two alarms publish as CloudWatch, as
[AWS describes for encrypted topics](https://repost.aws/knowledge-center/cloudwatch-configure-alarm-sns).
After fixing the cause, inspect and purge the DLQ so its alarm resets.

Both alarms publish to the same topic, so if the topic itself is broken
(deleted, its key disabled, or its policy changed) neither can deliver.
Check the alarm state in the CloudWatch console if alerts go quiet.

The DLQ only receives failures of async invocations (the notebook
state-change rule). The SSM Automation path invokes the Lambda
synchronously, so its failures show as failed Automation executions and
in the Config rule's remediation status, not in the DLQ.

## Outputs

| Name | Description |
|---|---|
| `lambda_function_arn` | ARN of the remediation Lambda |
| `sns_topic_arn` | ARN of the SNS notification topic |
| `dead_letter_queue_arn` | ARN of the Lambda's dead-letter queue (alarmed: see Failure alerts) |
| `config_rule_name` | Name of the AWS Config rule |

## Notes

- This module applies its **own** copy of the remediation Lambda
  (separate from `../event-driven/`'s) — the two modules are fully
  independent, matching the pattern used elsewhere in this repo.
- It also includes its own notebook state-change EventBridge rule so
  notebooks it flags and stops still get their settings fixed once
  actually stopped — the SSM Automation invocation only performs the
  "flag and stop" half.
- Auto-remediation retries up to 3 times, 60 seconds apart, before
  leaving the resource flagged non-compliant for manual review.
