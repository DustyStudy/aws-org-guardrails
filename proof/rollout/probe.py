"""Probe the canary rollout and its expiring exception, before and after expiry.

Same rule as ../probe.py: a probe must change nothing. Every request is an
ec2:ModifyInstanceAttribute DryRun, so an allowed call returns
DryRunOperation and a denied one returns an encoded authorization message.

A denial counts only when the decoded message is an explicit deny whose
matched statements are all Sids of the proof SCP, read from AWS
Organizations, and are the statements that case is about: the guardrail
for the administrator, ...ExceptionOffTarget for the exception role on the
other instance, ...ExceptionExpired for it on the excepted one after expiry.
The exception role cannot decode (it may only modify and describe
instances), so the canary administrator session decodes for it. A denial
that cannot be decoded, is an implicit deny, or matches a statement of any
other policy fails the probe.

The probe refuses to run unless the three profiles are the accounts of the
Terraform outputs and the SCP is attached to the canary target and nothing
else.

The SCP's content hash is printed in both phases: the same hash before and
after shows that nobody edited the policy to end the exception.

Usage:
    terraform -chdir=proof/rollout output -json > rollout-outputs.json
    python proof/rollout/probe.py --phase before --outputs rollout-outputs.json \\
        --management-profile <profile> --canary-profile <profile> --control-profile <profile>
Run it again with --phase after once expires_at has passed.
Identities go to stderr. The Markdown on stdout has account IDs replaced by
111122223333 and instances shown by name. Exits 1 if any probe differs from
its expectation, 2 if it refuses to run.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from pathlib import Path

import boto3
from botocore.exceptions import ClientError

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from probe import NOT_DENIED, SCP, assume

REGION = "us-east-1"
IMPLICIT = "implicit deny (no allow)"
OTHER_DENY = "explicit deny outside the proof SCP"
ERROR = "error"
ENCODED = "Encoded authorization failure message:"
# Clocks differ; stay this far from expires_at on either side.
MARGIN = timedelta(seconds=60)

# Which statements of the proof SCP a denial must come from.
BASE = "scp: guardrail"
OFF_TARGET = "scp: exception off target"
EXPIRED = "scp: exception expired"
SUFFIX = {OFF_TARGET: "ExceptionOffTarget", EXPIRED: "ExceptionExpired"}

# (principal, instance, request, expected before expiry, expected after)
CASES = [
    ("canary-admin", "excepted", "DisableApiTermination", BASE, BASE),
    ("canary-admin", "excepted", "DisableApiStop", BASE, BASE),
    ("exception-role", "excepted", "DisableApiTermination", NOT_DENIED, EXPIRED),
    ("exception-role", "excepted", "DisableApiStop", NOT_DENIED, EXPIRED),
    ("exception-role", "other", "DisableApiTermination", OFF_TARGET, OFF_TARGET),
    ("exception-role", "other", "DisableApiStop", OFF_TARGET, OFF_TARGET),
    ("canary-admin", "excepted", "SourceDestCheck", NOT_DENIED, NOT_DENIED),
    ("control-admin", "control", "DisableApiTermination", NOT_DENIED, NOT_DENIED),
    ("control-admin", "control", "DisableApiStop", NOT_DENIED, NOT_DENIED),
]


def phase_error(phase: str, expires_at: datetime, now: datetime) -> str | None:
    """Why this phase must not run now, or None."""
    if phase == "before" and now > expires_at - MARGIN:
        return f"refusing --phase before: it is {now:%H:%M:%SZ}, within {MARGIN} of expires_at or past it"
    if phase == "after" and now < expires_at + MARGIN:
        return f"refusing --phase after: it is {now:%H:%M:%SZ}, not yet {MARGIN} past expires_at"
    return None


def account_error(accounts: dict[str, str], out: dict) -> str | None:
    for name, account in accounts.items():
        if account != out[f"{name}_account_id"]:
            return f"refusing: the {name} profile is not the {name} account of the Terraform outputs"
    return None


def target_error(organizations: object, policy_id: str, canary_target_id: str) -> str | None:
    pages = organizations.get_paginator("list_targets_for_policy").paginate(PolicyId=policy_id)
    targets = {target["TargetId"] for page in pages for target in page["Targets"]}
    if targets != {canary_target_id}:
        return f"refusing: the SCP has {len(targets)} target(s), and they are not exactly the canary target"
    return None


def from_expected_statements(expected: str, sids: set[str]) -> bool:
    if expected == BASE:
        return not any(sid.endswith(tuple(SUFFIX.values())) for sid in sids)
    return expected in SUFFIX and any(sid.endswith(SUFFIX[expected]) for sid in sids)


def classify(call: Callable[[], object], decoder: object, scp_sids: set[str], expected: str) -> tuple[str, str]:
    """The result equals `expected` only for the outcome that case is about."""
    try:
        call()
    except ClientError as err:
        code = err.response["Error"]["Code"]
        message = err.response["Error"].get("Message", "")
        if code == "DryRunOperation":
            return NOT_DENIED, "DryRunOperation (would succeed)"
        if code != "UnauthorizedOperation" or ENCODED not in message:
            return ERROR, f"{code}: {message[:120]}"
        encoded = message.split(ENCODED, 1)[1].strip()
        try:
            decoded = json.loads(decoder.decode_authorization_message(EncodedMessage=encoded)["DecodedMessage"])
        except ClientError as decode_err:
            return ERROR, f"denied, but not decoded: {decode_err.response['Error']['Code']}"
        # The message also lists the matching Allow statements, with an empty Sid.
        matched = decoded.get("matchedStatements", {}).get("items", [])
        sids = {s.get("statementId", "?") for s in matched if s.get("effect") != "ALLOW"}
        listed = ", ".join(sorted(sids)) or "none"
        if not decoded.get("explicitDeny"):
            return IMPLICIT, f"matched statements: {listed}"
        if not sids or not sids <= scp_sids:
            return OTHER_DENY, listed
        if from_expected_statements(expected, sids):
            return expected, listed
        return SCP, f"not the statements expected: {listed}"
    return ERROR, "a DryRun request returned without DryRunOperation"


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--phase", required=True, choices=["before", "after"])
    parser.add_argument("--outputs", required=True, help="file with `terraform output -json` of proof/rollout")
    parser.add_argument("--management-profile", required=True)
    parser.add_argument("--canary-profile", required=True)
    parser.add_argument("--control-profile", required=True)
    args = parser.parse_args()

    out = {name: o["value"] for name, o in json.loads(Path(args.outputs).read_text(encoding="utf-8-sig")).items()}
    expires_at = datetime.fromisoformat(out["expires_at"])
    now = datetime.now(UTC)
    if problem := phase_error(args.phase, expires_at, now):
        print(problem, file=sys.stderr)
        return 2

    profiles = {"management": args.management_profile, "canary": args.canary_profile, "control": args.control_profile}
    base, accounts = {}, {}
    for name, profile in profiles.items():
        base[name] = boto3.Session(profile_name=profile, region_name=REGION)
        identity = base[name].client("sts").get_caller_identity()
        accounts[name] = identity["Account"]
        partition = identity["Arn"].split(":")[1]
        print(f"{name}: partition={partition} account={identity['Account']} region={REGION}", file=sys.stderr)
    organizations = base["management"].client("organizations")
    problem = account_error(accounts, out) or target_error(organizations, out["scp_id"], out["canary_target_id"])
    if problem:
        print(problem, file=sys.stderr)
        return 2

    content = organizations.describe_policy(PolicyId=out["scp_id"])["Policy"]["Content"]
    scp_sids = {statement["Sid"] for statement in json.loads(content)["Statement"]}

    sessions = {
        "canary-admin": base["canary"],
        "exception-role": assume(base["canary"], out["exception_role_arn"]),
        "control-admin": base["control"],
    }
    decoders = {
        "canary-admin": base["canary"].client("sts"),
        "exception-role": base["canary"].client("sts"),
        "control-admin": base["control"].client("sts"),
    }

    rows, failures = [], 0
    for principal, instance, attribute, *expected_by_phase in CASES:
        expected = expected_by_phase[args.phase == "after"]
        ec2 = sessions[principal].client("ec2")

        def call(ec2=ec2, instance=instance, attribute=attribute) -> object:
            return ec2.modify_instance_attribute(
                InstanceId=out["instance_ids"][instance], DryRun=True, **{attribute: {"Value": True}}
            )

        actual, detail = classify(call, decoders[principal], scp_sids, expected)
        ok = actual == expected
        failures += not ok
        rows.append(
            (principal, instance, f"{attribute}={{Value:true}}", expected, actual, detail, "pass" if ok else "**FAIL**")
        )

    print(f"Phase: {args.phase}. Exception expires_at {out['expires_at']}; probed at {now:%Y-%m-%dT%H:%M:%SZ}.\n")
    print(
        f"SCP content sha256 `{hashlib.sha256(content.encode()).hexdigest()}`, "
        f"{len(scp_sids)} statements, attached to the canary target only.\n"
    )
    print("| Principal | Instance | ModifyInstanceAttribute (DryRun) | Expected | Result | Detail | |")
    print("|---|---|---|---|---|---|---|")
    for row in rows:
        line = "| " + " | ".join(row) + " |"
        line = re.sub(r"\b\d{12}\b", "111122223333", line)
        print(re.sub(r"\bi-[0-9a-f]{8,17}\b", "i-0123456789abcdef0", line))
    print(f"\n{len(rows) - failures}/{len(rows)} probes matched their expectation.")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
