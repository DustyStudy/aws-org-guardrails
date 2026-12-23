"""Prove the detective and remediation modules end to end in a live account.

Nothing calls a remediation Lambda directly: the probe creates the condition
each module watches for and waits for the module to react. SNS messages are
read from SQS queues subscribed to the modules' topics.

* ai-agent-iam-auditor: the stack's two over-permissioned roles must be
  reported by a scheduled run, and the scoped one must not. One extra direct
  invocation reads the function's own result. Bedrock Agent action groups are
  not covered: new accounts can no longer create a Bedrock agent.
* bedrock-logging-enforcement: a scheduled run must repair logging after the
  probe changes it, and turn it back on after the probe deletes it.
* sagemaker-notebook-exposure/event-driven: two running ml.t3.medium notebooks
  must be stopped. Root access must be turned off on both; the one with direct
  internet access must stay flagged for recreation.
* sagemaker-notebook-exposure/config-rule: AWS Config must flag a third
  notebook and its remediation must run.
* Failure path: an async invocation that fails every retry must reach the
  dead-letter queue and raise both alarms. The other modules' DLQ alarms are
  raised with a test message.

Takes about 30 minutes, most of it waiting for notebooks and alarms. The
notebooks, logging configuration and log objects are removed at the end, so
that `terraform destroy` works; `--cleanup-only` repeats just that part.

Usage:
    terraform -chdir=proof/modules output -json > outputs.json
    python proof/modules/probe.py --profile <sandbox-admin-profile> --outputs outputs.json
Writes a Markdown table to stdout with account IDs replaced by 111122223333.
Exits 1 if any check fails.
"""

from __future__ import annotations

import argparse
import contextlib
import json
import re
import sys
import time
from collections.abc import Callable
from datetime import UTC, datetime
from pathlib import Path

import boto3
from botocore.exceptions import ClientError

PROBE = "guardrails-probe"
PENDING_TAG = "sagemaker-remediation-pending"
ROOT_ONLY, INTERNET, CONFIG = f"{PROBE}-root", f"{PROBE}-internet", f"{PROBE}-config"
MISSING = f"{PROBE}-missing"
DEADLINE_SECONDS = 45 * 60
LOGGING_FLAGS = ("textDataDeliveryEnabled", "imageDataDeliveryEnabled", "embeddingDataDeliveryEnabled")


def log(message: str) -> None:
    print(f"{time.strftime('%H:%M:%S')} {message}", file=sys.stderr, flush=True)


def queue_url(sqs: object, arn: str) -> str:
    return sqs.get_queue_url(QueueName=arn.rsplit(":", 1)[1])["QueueUrl"]


class Inbox:
    """Everything the modules' SNS topics have delivered so far."""

    def __init__(self, queues: list[tuple[object, str]], topics: dict[str, str]) -> None:
        self.queues = queues
        self.names = {arn: name for name, arn in topics.items()}
        self.messages: list[tuple[str, str, str]] = []

    def drain(self) -> None:
        for sqs, url in self.queues:
            while batch := sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10).get("Messages"):
                for message in batch:
                    body = json.loads(message["Body"])
                    entry = (self.names.get(body["TopicArn"], "?"), body.get("Subject") or "", body["Message"])
                    self.messages.append(entry)
                    log(f"inbox: {entry[0]}: {entry[1]}")
                    sqs.delete_message(QueueUrl=url, ReceiptHandle=message["ReceiptHandle"])

    def count(self, module: str, subject: str, text: str = "") -> int:
        return sum(m == module and subject in s and text in b for m, s, b in self.messages)


def logging_state(config: dict | None, bucket: str) -> str:
    """'on' when it matches the module's defaults, else 'off' or 'drifted'."""
    if not config:
        return "off"
    flags = tuple(bool(config.get(f)) for f in LOGGING_FLAGS)
    right_place = (config.get("s3Config") or {}).get("bucketName") == bucket and config.get("cloudWatchConfig")
    return "on" if flags == (True, False, False) and right_place else "drifted"


def audit_verdict(body: dict, wide: str, scoped: str, tool: str) -> list[str]:
    """What is wrong with the auditor's result; empty when it is right."""
    flagged = set(body["flagged_roles"])
    problems = [f"{role} not reported" for role in (wide, tool) if role not in flagged]
    if scoped in flagged:
        problems.append(f"{scoped} reported")
    if not body["complete"]:
        problems.append(f"incomplete: {body['gaps']}")
    return problems


class Notebook:
    def __init__(self, client: object, name: str) -> None:
        self.client, self.name = client, name

    def describe(self) -> dict:
        try:
            return self.client.describe_notebook_instance(NotebookInstanceName=self.name)
        except ClientError as err:
            # SageMaker answers ValidationException for a notebook that does not exist.
            if err.response["Error"]["Code"] in ("ValidationException", "ResourceNotFound"):
                return {}
            raise

    def pending(self, description: dict) -> bool:
        tags = self.client.list_tags(ResourceArn=description["NotebookInstanceArn"])["Tags"]
        return any(t["Key"] == PENDING_TAG for t in tags)

    def settled(self, pending: bool) -> bool:
        """Stopped, root access off, and the pending tag kept or cleared as expected."""
        d = self.describe()
        return (
            d.get("NotebookInstanceStatus") == "Stopped"
            and d["RootAccess"] == "Disabled"
            and self.pending(d) == pending
        )


def current_logging(bedrock: object) -> dict | None:
    return bedrock.get_model_invocation_logging_configuration().get("loggingConfig")


def bedrock_wrote(s3: object, bucket: str) -> bool:
    """Bedrock tests the destination when logging is turned on: an SSE-KMS object proves the bucket and key policy."""
    objects = s3.list_objects_v2(Bucket=bucket, MaxKeys=1).get("Contents", [])
    return bool(objects) and s3.head_object(Bucket=bucket, Key=objects[0]["Key"])["ServerSideEncryption"] == "aws:kms"


def cleanup(home: boto3.Session, config: boto3.Session, out: dict) -> None:
    log("cleaning up")
    events, bedrock, s3 = home.client("events"), home.client("bedrock"), home.client("s3")
    # Without this the next scheduled run would turn logging back on.
    with contextlib.suppress(events.exceptions.ResourceNotFoundException):
        events.disable_rule(Name="bedrock-logging-enforcement-schedule")
    state = current_logging(bedrock)
    if state and (state.get("s3Config") or {}).get("bucketName") == out["bedrock_log_bucket"]:
        bedrock.delete_model_invocation_logging_configuration()

    for client, name in (
        (home.client("sagemaker"), ROOT_ONLY),
        (home.client("sagemaker"), INTERNET),
        (config.client("sagemaker"), CONFIG),
    ):
        notebook = Notebook(client, name)
        for _ in range(90):
            status = notebook.describe().get("NotebookInstanceStatus")
            if status in (None, "Deleting"):
                break
            if status == "InService":
                client.stop_notebook_instance(NotebookInstanceName=name)
            elif status in ("Stopped", "Failed"):
                client.delete_notebook_instance(NotebookInstanceName=name)
            time.sleep(10)
        else:
            log(f"{name} could not be deleted: rerun with --cleanup-only")

    for bucket in (out["bedrock_log_bucket"], f"bedrock-logging-enforcement-access-logs-{out['account_id']}"):
        with contextlib.suppress(s3.exceptions.NoSuchBucket):
            for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
                for item in page.get("Versions", []) + page.get("DeleteMarkers", []):
                    s3.delete_object(Bucket=bucket, Key=item["Key"], VersionId=item["VersionId"])


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--profile", required=True)
    parser.add_argument("--outputs", required=True, help="file written by `terraform output -json`")
    parser.add_argument("--cleanup-only", action="store_true", help="remove what an earlier run left behind")
    args = parser.parse_args()

    out = json.loads(Path(args.outputs).read_text(encoding="utf-8-sig"))["probe"]["value"]
    home = boto3.Session(profile_name=args.profile, region_name=out["region"])
    config = boto3.Session(profile_name=args.profile, region_name=out["config_region"])
    if home.client("sts").get_caller_identity()["Account"] != out["account_id"]:
        sys.exit("refusing to run: the profile is not in the account the stack was applied to")
    if args.cleanup_only:
        cleanup(home, config, out)
        return 0

    sagemaker, sagemaker2 = home.client("sagemaker"), config.client("sagemaker")
    root_only, internet = Notebook(sagemaker, ROOT_ONLY), Notebook(sagemaker, INTERNET)
    drifted = Notebook(sagemaker2, CONFIG)
    if any(n.describe() for n in (root_only, internet, drifted)):
        sys.exit("refusing to run: a probe notebook already exists; run with --cleanup-only first")
    bedrock, s3 = home.client("bedrock"), home.client("s3")
    if logging_state(current_logging(bedrock), out["bedrock_log_bucket"]) == "drifted":
        sys.exit("refusing to run: Bedrock logging in this account points somewhere else")

    lambdas = home.client("lambda")
    sqs, sqs2 = home.client("sqs"), config.client("sqs")
    cfg, ssm2 = config.client("config"), config.client("ssm")
    inbox = Inbox([(sqs, out["inbox_url"]), (sqs2, out["config_inbox_url"])], out["topic_arns"])
    dlqs = out["dead_letter_queue_arns"]
    checks: dict[tuple[str, str], Callable[[], bool]] = {}
    passed: dict[tuple[str, str], str] = {}

    def tick() -> None:
        inbox.drain()
        for key, check in checks.items():
            if key in passed:
                continue
            try:
                ok = check()
            except ClientError as err:
                log(f"{key[1]}: {err.response['Error']['Code']}, will retry")
                continue
            if ok:
                passed[key] = f"{(time.monotonic() - started) / 60:.0f} min"
                log(f"pass: {key[0]}: {key[1]}")

    started, started_at = time.monotonic(), datetime.now(UTC)
    try:
        # --- Create the conditions ------------------------------------------------
        role = {"RoleArn": out["notebook_role_arn"], "InstanceType": "ml.t3.medium", "RootAccess": "Enabled"}
        log("creating three notebooks")
        sagemaker.create_notebook_instance(
            NotebookInstanceName=ROOT_ONLY,
            DirectInternetAccess="Disabled",
            SubnetId=out["subnet_id"],
            SecurityGroupIds=[out["security_group_id"]],
            **role,
        )
        sagemaker.create_notebook_instance(NotebookInstanceName=INTERNET, DirectInternetAccess="Enabled", **role)
        sagemaker2.create_notebook_instance(NotebookInstanceName=CONFIG, DirectInternetAccess="Enabled", **role)
        # The notebook does not exist, so every attempt fails and Lambda sends the event to the DLQ.
        lambdas.invoke(
            FunctionName=out["notebook_function"],
            InvocationType="Event",
            Payload=json.dumps({"notebook_instance_name": MISSING}),
        )
        for name, client in (("auditor", sqs), ("logging", sqs), ("notebook_config", sqs2)):
            client.send_message(QueueUrl=queue_url(client, dlqs[name]), MessageBody="guardrails live proof")

        # --- What must happen --------------------------------------------------------
        def audit_result() -> bool:
            reply = lambdas.invoke(FunctionName=out["auditor_function"])
            result = json.loads(reply["Payload"].read())
            if "FunctionError" in reply:
                log(f"auditor failed: {result.get('errorMessage')}")
                return False
            problems = audit_verdict(json.loads(result["body"]), out["wide_role"], out["scoped_role"], out["tool_role"])
            if problems:
                log(f"auditor: {problems}")
            return not problems

        def dead_letter() -> bool:
            url = queue_url(sqs, dlqs["notebook_event"])
            for message in sqs.receive_message(QueueUrl=url, VisibilityTimeout=1).get("Messages", []):
                if MISSING in message["Body"]:
                    return True
            return False

        next_evaluation = [0.0]

        def config_flagged() -> bool:
            # A periodic rule only sees the notebook when it runs, so ask for a run every few minutes.
            if time.monotonic() > next_evaluation[0]:
                next_evaluation[0] = time.monotonic() + 180
                with contextlib.suppress(ClientError):
                    cfg.start_config_rules_evaluation(ConfigRuleNames=[out["config_rule_name"]])
            results = cfg.get_compliance_details_by_config_rule(
                ConfigRuleName=out["config_rule_name"], ComplianceTypes=["NON_COMPLIANT"]
            )["EvaluationResults"]
            ids = [r["EvaluationResultIdentifier"]["EvaluationResultQualifier"]["ResourceId"] for r in results]
            return any(CONFIG in i for i in ids)

        def config_remediated() -> bool:
            # The Lambda's own answer, not just the automation status: the step succeeds on any reply.
            runs = ssm2.describe_automation_executions(
                Filters=[{"Key": "DocumentNamePrefix", "Values": ["sagemaker-notebook-config-"]}]
            )["AutomationExecutionMetadataList"]
            for run in runs:
                if run["AutomationExecutionStatus"] != "Success" or run["ExecutionStartTime"] < started_at:
                    continue
                steps = ssm2.get_automation_execution(AutomationExecutionId=run["AutomationExecutionId"])
                outputs = json.dumps(steps["AutomationExecution"]["StepExecutions"][0].get("Outputs", {}))
                if "remediated" in outputs and "true" in outputs and "errorMessage" not in outputs:
                    return True
            return False

        repaired = "Re-enabled Bedrock"
        auditor, enforcement = "ai-agent-iam-auditor", "bedrock-logging-enforcement"
        event, rule = "notebook-exposure/event-driven", "notebook-exposure/config-rule"
        root_stopped = f"Stopping non-compliant SageMaker notebook {ROOT_ONLY}"
        recreate = f"notebook {INTERNET} needs to be recreated"
        checks.update(
            {
                (auditor, "Reports both over-permissioned roles, not the scoped one; no read gaps"): audit_result,
                (auditor, "Scheduled run delivers the report over the encrypted topic"): lambda: (
                    inbox.count("auditor", "over-permissioned role(s) found", out["tool_role"]) > 0
                ),
                (auditor, "DLQ alarm notifies the topic"): lambda: inbox.count("auditor", "ALARM", "audit-dlq") > 0,
                (enforcement, "Bedrock can write to the SSE-KMS bucket"): lambda: bedrock_wrote(
                    s3, out["bedrock_log_bucket"]
                ),
                (enforcement, "DLQ alarm notifies the topic"): lambda: (
                    inbox.count("logging", "ALARM", "enforcement-dlq") > 0
                ),
                (event, "Running notebook with root access is stopped, and notified"): lambda: (
                    inbox.count("notebook_event", root_stopped) > 0
                ),
                (event, "Its root access is disabled and the pending tag cleared"): lambda: root_only.settled(False),
                (event, "The finished remediation is notified"): lambda: (
                    inbox.count("notebook_event", f"Remediated SageMaker notebook {ROOT_ONLY}") > 0
                ),
                (event, "Notebook with direct internet access ends stopped, root off, still flagged"): lambda: (
                    internet.settled(True)
                ),
                (event, "Its recreation notice is delivered"): lambda: inbox.count("notebook_event", recreate) > 0,
                (event, "An invocation that fails every retry reaches the DLQ"): dead_letter,
                (event, "Lambda error alarm notifies the topic"): lambda: (
                    inbox.count("notebook_event", "ALARM", "remediate-sagemaker-exposure-errors") > 0
                ),
                (event, "DLQ alarm notifies the topic"): lambda: (
                    inbox.count("notebook_event", "ALARM", "remediation-dlq") > 0
                ),
                (rule, "Config rule marks the notebook NON_COMPLIANT"): config_flagged,
                (rule, "Automatic remediation runs the Lambda through SSM Automation"): config_remediated,
                (rule, "The notebook ends stopped, root off, still flagged"): lambda: drifted.settled(True),
                (rule, "DLQ alarm notifies the topic"): lambda: (
                    inbox.count("notebook_config", "ALARM", "remediation-dlq") > 0
                ),
            }
        )

        # --- Drift: change logging, then delete it, once the previous state is repaired ---
        bucket = out["bedrock_log_bucket"]
        repairs = [-1]  # the first notice may predate the inbox subscription

        def change() -> None:
            wrong = current_logging(bedrock) | {"textDataDeliveryEnabled": False}
            bedrock.put_model_invocation_logging_configuration(loggingConfig=wrong)

        drifts = [
            ("Repairs logging after its text delivery is turned off", change),
            ("Turns logging back on after it is deleted", bedrock.delete_model_invocation_logging_configuration),
        ]

        def repaired_again(expected: int) -> Callable[[], bool]:
            return lambda: (
                inbox.count("logging", repaired) >= expected and logging_state(current_logging(bedrock), bucket) == "on"
            )

        total = len(checks) + len(drifts)
        while len(passed) < total and time.monotonic() - started < DEADLINE_SECONDS:
            tick()
            # The previous repair must be notified first, so each notice is tied to one drift.
            done = inbox.count("logging", repaired)
            if drifts and done > repairs[0] and logging_state(current_logging(bedrock), bucket) == "on":
                repairs[0] = done
                description, make_drift = drifts.pop(0)
                log(f"drift: {description}")
                make_drift()
                checks[(enforcement, description)] = repaired_again(done + 1)
            time.sleep(15)
        for description, _ in drifts:
            checks[(enforcement, description)] = lambda: False
    finally:
        cleanup(home, config, out)

    print("| Module | Check | Result | Seen after |")
    print("|---|---|---|---|")
    for key in sorted(checks):
        row = f"| {key[0]} | {key[1]} | {'pass' if key in passed else '**FAIL**'} | {passed.get(key, '-')} |"
        print(re.sub(r"\b\d{12}\b", "111122223333", row))
    print(f"\n{len(passed)}/{len(checks)} checks passed.")
    return 0 if len(passed) == len(checks) else 1


if __name__ == "__main__":
    sys.exit(main())
