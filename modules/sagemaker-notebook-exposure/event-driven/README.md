# sagemaker-notebook-exposure / event-driven (Terraform)

Detects SageMaker notebook instances created or updated with **direct
internet access** or **root access** enabled and stops them. Root access
is then disabled automatically. Direct internet access cannot be changed on
an existing notebook (`UpdateNotebookInstance` has no such parameter), so
those notebooks keep the pending tag, are stopped again whenever they reach
`InService`, and you are notified to recreate them in a VPC subnet with
`DirectInternetAccess=Disabled`.

## Why this is two EventBridge rules, not one

SageMaker only allows changing `RootAccess` while a notebook instance is
**stopped**. Stopping a running instance
takes a couple of minutes — too long to block inside one Lambda
invocation — so this is a two-phase flow, both handled by the same
Lambda:

1. **`notebook_create_or_update`** rule — matches
   successful `CreateNotebookInstance`/`UpdateNotebookInstance`
   CloudTrail events (calls with an `errorCode`, such as a quota or SCP
   denial, are ignored because no notebook was created or changed). If
   the notebook is non-compliant, the Lambda tags it
   `sagemaker-remediation-pending=true` and stops it if running.
2. **`notebook_state_change`** rule — matches SageMaker's own **native**
   "Notebook Instance State Change" event. When a notebook reaches
   `Stopped` and carries the pending tag, the Lambda disables
   `RootAccess` and waits for the update to bring it back to `Stopped`.
   If `DirectInternetAccess` is still enabled it keeps the tag and
   notifies you to recreate the notebook. Otherwise it clears the tag and
   (only if `auto_restart = true`) starts it back up. When a notebook
   reaches `InService` (first seen while `Pending`, or restarted before
   recreation), the Lambda checks and stops it as in step 1.

By default the notebook is left **stopped** after remediation.

## Usage

```hcl
module "sagemaker_notebook_exposure_event_driven" {
  source = "github.com/DustyStudy/aws-org-guardrails//modules/sagemaker-notebook-exposure/event-driven"

  notification_email = "you@example.com"
  auto_restart        = false
}
```

Requires `hashicorp/aws` 6.x (`>= 6.0, < 7.0`) and the `hashicorp/archive` provider.

[Live-tested in GovCloud](../../../docs/PROOF.md#run-5-2026-12-23-bedrock-api-keys-and-the-lambda-modules-in-govcloud),
not in commercial. ARNs use the current partition, and a
mocked `terraform test` run renders the module for `aws-us-gov`/`us-gov-west-1`.
In `aws-us-gov` the Lambda sets `AWS_USE_FIPS_ENDPOINT=true`, so its
SageMaker and SNS calls use the FIPS endpoints.

The stop-then-fix step depends on SageMaker's "SageMaker Notebook Instance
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
| `name_prefix` | Prefix for all resource names | `sagemaker-notebook-exposure` |
| `notification_email` | Email to subscribe to the SNS topic (optional) | `""` |
| `auto_restart` | Restart the notebook after remediation | `false` |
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

## Outputs

| Name | Description |
|---|---|
| `lambda_function_arn` | ARN of the remediation Lambda |
| `sns_topic_arn` | ARN of the SNS notification topic |
| `dead_letter_queue_arn` | ARN of the Lambda's dead-letter queue (alarmed: see Failure alerts) |

## Testing it

```bash
aws sagemaker create-notebook-instance \
  --notebook-instance-name test-exposure-check \
  --instance-type ml.t3.medium \
  --role-arn arn:aws:iam::ACCOUNT_ID:role/YourSageMakerExecutionRole \
  --direct-internet-access Enabled
```

Within a few minutes the notebook should get tagged and stopped, with root
access disabled. Direct internet access cannot be changed on an existing
notebook, so it stays flagged and a notice says to recreate it.

## Notes

- Use only one of this module and `../config-rule/` per account and
  region: both subscribe to the
  same notebook state-change event, and their Lambdas would race (duplicate
  stop and update calls, false "FAILED to remediate" emails, `lambda_errors`
  alarms).
  `../config-rule/` also catches pre-existing notebooks and drift, but only
  for direct internet access (there's no AWS Config managed rule for
  notebook root access yet), so this module is the only coverage for
  newly-set root access.
