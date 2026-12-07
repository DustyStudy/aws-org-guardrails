"""Behavior tests for the rollout proof SCP (proof/rollout/exception-scp).

The directory has no provider, so it is planned offline like the render
fixture, and the tests evaluate the JSON that proof/rollout attaches: the
guardrail for everyone in the canary, and an exception for one role on one
instance that ends at expires_at with no edit to the policy.
"""

import importlib.util
import json
import os
import subprocess
import tempfile
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from botocore.exceptions import ClientError

from guardrails_tools.iam_eval import Decision, Request, UnsupportedPolicyFeature, evaluate, scp_decision
from guardrails_tools.render import ROOT, terraform_binary

MODULE = ROOT / "proof" / "rollout" / "exception-scp"
ACCOUNT = "111122223333"
OTHER_ACCOUNT = "444455556666"
ADMIN = (
    f"arn:aws:iam::{ACCOUNT}:role/aws-reserved/sso.amazonaws.com/AWSReservedSSO_AdministratorAccess_0123456789abcdef"
)
EXCEPTION_ROLE = f"arn:aws:iam::{ACCOUNT}:role/rollout-exception"
BREAKGLASS = f"arn:aws:iam::{ACCOUNT}:role/security-breakglass"
EXCEPTED = f"arn:aws:ec2:us-east-1:{ACCOUNT}:instance/i-0123456789abcdef0"
OTHER = f"arn:aws:ec2:us-east-1:{ACCOUNT}:instance/i-0fedcba9876543210"
EXPIRES_AT = "2026-12-01T18:00:00Z"
BEFORE = "2026-12-01T17:59:59Z"
AFTER = "2026-12-01T18:00:01Z"

# EC2 sets both key forms for either request form (docs/PROOF.md run 3);
# each form is also tested alone, since each statement keys on one.
PROTECTION_CHANGES = [
    {"ec2:Attribute/DisableApiTermination": "true", "ec2:Attribute": "disableApiTermination"},
    {"ec2:Attribute/DisableApiStop": "true", "ec2:Attribute": "disableApiStop"},
    {"ec2:Attribute/DisableApiTermination": "false"},
    {"ec2:Attribute/DisableApiStop": "true"},
    {"ec2:Attribute": "disableApiStop"},
]


def _render(partition="aws", exception_role=EXCEPTION_ROLE, excepted=EXCEPTED) -> str:
    tf = terraform_binary()
    tf_vars = {
        "partition": partition,
        # The organization's settings, as in proof/rollout/main.tf, so the size test sees the real policy.
        "exempt_principal_arns": [
            f"arn:{partition}:iam::*:role/security-breakglass",
            f"arn:{partition}:iam::*:role/security-pipeline",
            f"arn:{partition}:iam::*:role/ProwlerScan",
            f"arn:{partition}:iam::*:role/stacksets-exec-*",
        ],
        "protected_role_name_prefixes": [
            "OrganizationAccountAccessRole",
            "security-",
            "ProwlerScan",
            "stacksets-exec-",
        ],
        "exception_role_arn": exception_role,
        "excepted_instance_arn": excepted,
        "expires_at": EXPIRES_AT,
    }
    args = [f"-var={name}={value if isinstance(value, str) else json.dumps(value)}" for name, value in tf_vars.items()]
    with tempfile.TemporaryDirectory() as tmp:
        env = {**os.environ, "TF_DATA_DIR": str(Path(tmp) / ".terraform"), "TF_IN_AUTOMATION": "1"}
        plan = str(Path(tmp) / "plan.bin")
        run = dict(cwd=MODULE, env=env, check=True, capture_output=True, text=True)
        subprocess.run([tf, "init", "-input=false", "-backend=false"], **run)  # noqa: S603
        subprocess.run([tf, "plan", "-input=false", "-lock=false", f"-out={plan}", *args], **run)  # noqa: S603
        shown = subprocess.run([tf, "show", "-json", plan], **run)  # noqa: S603
    return json.loads(shown.stdout)["planned_values"]["outputs"]["json"]["value"]


@pytest.fixture(scope="module")
def scp_raw() -> str:
    return _render()


@pytest.fixture(scope="module")
def scp(scp_raw) -> dict:
    return json.loads(scp_raw)


def modify(principal, resource, now, **context):
    return Request(
        "ec2:ModifyInstanceAttribute",
        resource,
        {"aws:PrincipalArn": principal, "aws:PrincipalAccount": ACCOUNT, "aws:CurrentTime": now, **context},
    )


def test_policy_fits_one_scp_and_only_denies(scp_raw, scp):
    assert len(scp_raw) <= 5120
    sids = [statement["Sid"] for statement in scp["Statement"]]
    assert all(sid.isalnum() for sid in sids)
    # Prefixed, so no other policy in the organization (the baseline bundles
    # included) shares a Sid with the proof and can pass for it in the probe.
    assert sids == [
        f"RolloutProof{base}{suffix}"
        for suffix in ("", "ExceptionOffTarget", "ExceptionExpired")
        for base in (
            "DenyInstanceDisableApiTerminationChange",
            "DenyInstanceDisableApiStopChange",
            "DenyInstanceProtectionAttributeChange",
        )
    ]
    assert {statement["Effect"] for statement in scp["Statement"]} == {"Deny"}


@pytest.mark.parametrize("change", PROTECTION_CHANGES)
@pytest.mark.parametrize("now", [BEFORE, AFTER])
def test_canary_administrator_is_denied_on_the_excepted_instance(scp, change, now):
    assert scp_decision([scp], modify(ADMIN, EXCEPTED, now, **change)) is Decision.EXPLICIT_DENY


@pytest.mark.parametrize("change", PROTECTION_CHANGES)
def test_exception_role_is_allowed_on_the_excepted_instance_before_expiry(scp, change):
    assert scp_decision([scp], modify(EXCEPTION_ROLE, EXCEPTED, BEFORE, **change)) is Decision.ALLOW


@pytest.mark.parametrize("change", PROTECTION_CHANGES)
@pytest.mark.parametrize("now", [BEFORE, AFTER])
def test_exception_role_is_denied_on_any_other_instance(scp, change, now):
    assert scp_decision([scp], modify(EXCEPTION_ROLE, OTHER, now, **change)) is Decision.EXPLICIT_DENY


@pytest.mark.parametrize("change", PROTECTION_CHANGES)
@pytest.mark.parametrize("now", [EXPIRES_AT, AFTER, "2027-06-01T00:00:00Z", "2026-12-01T13:00:00-05:00"])
def test_exception_ends_at_expires_at_without_a_policy_change(scp, change, now):
    assert scp_decision([scp], modify(EXCEPTION_ROLE, EXCEPTED, now, **change)) is Decision.EXPLICIT_DENY


@pytest.mark.parametrize("principal", [ADMIN, EXCEPTION_ROLE])
@pytest.mark.parametrize("context", [{"ec2:Attribute/SourceDestCheck": "true", "ec2:Attribute": "sourceDestCheck"}, {}])
def test_unrelated_attribute_changes_stay_allowed(scp, principal, context):
    for resource in (EXCEPTED, OTHER):
        assert scp_decision([scp], modify(principal, resource, AFTER, **context)) is Decision.ALLOW


@pytest.mark.parametrize("change", PROTECTION_CHANGES)
def test_same_named_role_in_another_account_is_not_covered(scp, change):
    # If the SCP ever reached another account, its rollout-exception role
    # would get the guardrail, not the exception.
    role = f"arn:aws:iam::{OTHER_ACCOUNT}:role/rollout-exception"
    for resource in (EXCEPTED, f"arn:aws:ec2:us-east-1:{OTHER_ACCOUNT}:instance/i-0123456789abcdef0"):
        assert scp_decision([scp], modify(role, resource, BEFORE, **change)) is Decision.EXPLICIT_DENY


def test_organization_exempt_roles_keep_their_exemption(scp):
    request = modify(BREAKGLASS, OTHER, AFTER, **PROTECTION_CHANGES[0])
    assert scp_decision([scp], request) is Decision.ALLOW


def test_govcloud_render_behaves_the_same():
    # proof/rollout/main.tf passes the provider's partition, so the GovCloud
    # test org gets this render.
    def gov(arn):
        return arn.replace("arn:aws:", "arn:aws-us-gov:").replace(":us-east-1:", ":us-gov-west-1:")

    admin, role, breakglass, excepted, other = map(gov, (ADMIN, EXCEPTION_ROLE, BREAKGLASS, EXCEPTED, OTHER))
    raw = _render("aws-us-gov", role, excepted)
    assert len(raw) <= 5120
    assert "arn:aws:" not in raw
    scp = json.loads(raw)
    change = PROTECTION_CHANGES[0]
    assert scp_decision([scp], modify(admin, excepted, BEFORE, **change)) is Decision.EXPLICIT_DENY
    assert scp_decision([scp], modify(role, excepted, BEFORE, **change)) is Decision.ALLOW
    assert scp_decision([scp], modify(role, other, BEFORE, **change)) is Decision.EXPLICIT_DENY
    assert scp_decision([scp], modify(role, excepted, AFTER, **change)) is Decision.EXPLICIT_DENY
    assert scp_decision([scp], modify(breakglass, other, AFTER, **change)) is Decision.ALLOW


# --- the evaluator operator this policy added -------------------------------


def _expiry(value):
    deny = {"Effect": "Deny", "Action": "*", "Resource": "*", "Condition": {"DateGreaterThanEquals": value}}
    return {"Version": "2012-10-17", "Statement": [deny]}


@pytest.mark.parametrize(
    ("now", "expected"),
    [
        ("2026-12-01T17:59:59Z", Decision.IMPLICIT_DENY),
        ("2026-12-01T18:00:00Z", Decision.EXPLICIT_DENY),
        ("2026-12-01T18:00:00+00:00", Decision.EXPLICIT_DENY),
        ("2026-12-01T12:59:59-05:00", Decision.IMPLICIT_DENY),
        (None, Decision.IMPLICIT_DENY),
    ],
)
def test_date_greater_than_equals(now, expected):
    context = {} if now is None else {"aws:CurrentTime": now}
    assert evaluate([_expiry({"aws:CurrentTime": EXPIRES_AT})], Request("s3:GetObject", context=context)) is expected


@pytest.mark.parametrize("value", ["tomorrow", "2026-12-01T18:00:00", "${aws:TokenIssueTime}"])
def test_date_operator_rejects_what_it_cannot_compare(value):
    with pytest.raises(UnsupportedPolicyFeature):
        evaluate([_expiry({"aws:CurrentTime": value})], Request("s3:GetObject", context={"aws:CurrentTime": BEFORE}))


# --- probe.py: the parts that decide what counts as proof -------------------


@pytest.fixture(scope="module")
def probe():
    spec = importlib.util.spec_from_file_location("rollout_probe", ROOT / "proof" / "rollout" / "probe.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_probe_refuses_a_phase_on_the_wrong_side_of_expiry(probe):
    expires_at = datetime(2026, 12, 1, 18, tzinfo=UTC)
    minute = timedelta(minutes=1)
    assert probe.phase_error("before", expires_at, expires_at - 2 * minute) is None
    assert probe.phase_error("before", expires_at, expires_at + 2 * minute)
    assert probe.phase_error("before", expires_at, expires_at - minute / 2)
    assert probe.phase_error("after", expires_at, expires_at + 2 * minute) is None
    assert probe.phase_error("after", expires_at, expires_at - 2 * minute)
    assert probe.phase_error("after", expires_at, expires_at + minute / 2)


class _Decoder:
    def __init__(self, *sids, explicit=True, fails=False):
        self.decoded = {"explicitDeny": explicit, "matchedStatements": {"items": [{"statementId": s} for s in sids]}}
        self.fails = fails

    def decode_authorization_message(self, EncodedMessage):
        if self.fails:
            raise ClientError({"Error": {"Code": "AccessDenied", "Message": ""}}, "DecodeAuthorizationMessage")
        return {"DecodedMessage": json.dumps(self.decoded)}


def _raises(code, message=""):
    def call():
        raise ClientError({"Error": {"Code": code, "Message": message}}, "ModifyInstanceAttribute")

    return call


_DENIED = _raises("UnauthorizedOperation", "You are not authorized. Encoded authorization failure message: abc")
_TERMINATION = "RolloutProofDenyInstanceDisableApiTerminationChange"
_ATTRIBUTE = "RolloutProofDenyInstanceProtectionAttributeChange"


@pytest.fixture(scope="module")
def proof_sids(scp):
    return {statement["Sid"] for statement in scp["Statement"]}


def test_probe_accepts_each_denial_only_from_the_statements_that_should_cause_it(probe, proof_sids):
    def result(expected, *sids):
        return probe.classify(_DENIED, _Decoder(*sids), proof_sids, expected)[0]

    off_target, expired = f"{_TERMINATION}ExceptionOffTarget", f"{_ATTRIBUTE}ExceptionExpired"
    assert result(probe.BASE, _TERMINATION, _ATTRIBUTE) == probe.BASE
    assert result(probe.OFF_TARGET, off_target) == probe.OFF_TARGET
    assert result(probe.OFF_TARGET, off_target, expired) == probe.OFF_TARGET  # after expiry both match
    assert result(probe.EXPIRED, expired) == probe.EXPIRED

    # Denied by the proof SCP, but not by the statements the case is about.
    assert result(probe.BASE, _TERMINATION, off_target) == probe.SCP
    assert result(probe.BASE, expired) == probe.SCP
    assert result(probe.OFF_TARGET, expired) == probe.SCP
    assert result(probe.OFF_TARGET, _TERMINATION) == probe.SCP
    assert result(probe.EXPIRED, off_target) == probe.SCP
    assert result(probe.NOT_DENIED, _TERMINATION) == probe.SCP


def test_probe_rejects_a_denial_by_another_policy_that_reuses_the_module_sids(probe, proof_sids):
    # The baseline bundle with deny_instance_protection_changes on renders these Sids.
    module_sid = "DenyInstanceDisableApiTerminationChange"
    assert probe.classify(_DENIED, _Decoder(module_sid), proof_sids, probe.BASE)[0] == probe.OTHER_DENY
    assert probe.classify(_DENIED, _Decoder(_TERMINATION, module_sid), proof_sids, probe.BASE)[0] == probe.OTHER_DENY
    assert probe.classify(_DENIED, _Decoder(), proof_sids, probe.BASE)[0] == probe.OTHER_DENY


def test_probe_ignores_unnamed_allow_statements_but_not_an_unnamed_deny(probe, proof_sids):
    # The shape of a real decoded message (live run, 2026-11-29).
    decoder = _Decoder()
    items = [{"statementId": _TERMINATION, "effect": "DENY"}, {"statementId": "", "effect": "ALLOW"}]
    decoder.decoded["matchedStatements"]["items"] = items
    assert probe.classify(_DENIED, decoder, proof_sids, probe.BASE) == (probe.BASE, _TERMINATION)
    items[1]["effect"] = "DENY"
    assert probe.classify(_DENIED, decoder, proof_sids, probe.BASE)[0] == probe.OTHER_DENY


def test_probe_never_reads_an_undecoded_or_implicit_denial_as_the_scp(probe, proof_sids):
    # An identity policy with no allow is not evidence about the SCP.
    implicit = _Decoder(explicit=False)
    assert probe.classify(_DENIED, implicit, proof_sids, probe.BASE)[0] == probe.IMPLICIT
    assert probe.classify(_DENIED, _Decoder(fails=True), proof_sids, probe.BASE)[0] == probe.ERROR
    unencoded = _raises("UnauthorizedOperation", "no encoded message")
    assert probe.classify(unencoded, _Decoder(), proof_sids, probe.BASE)[0] == probe.ERROR
    missing = _raises("InvalidInstanceID.NotFound")
    assert probe.classify(missing, _Decoder(), proof_sids, probe.NOT_DENIED)[0] == probe.ERROR
    assert probe.classify(lambda: None, _Decoder(), proof_sids, probe.NOT_DENIED)[0] == probe.ERROR
    assert probe.classify(_raises("DryRunOperation"), _Decoder(), proof_sids, probe.NOT_DENIED)[0] == probe.NOT_DENIED


def test_probe_cases_name_the_statements_each_denial_must_come_from(probe):
    by_case = {(principal, instance, attribute): by_phase for principal, instance, attribute, *by_phase in probe.CASES}
    for attribute in ("DisableApiTermination", "DisableApiStop"):
        assert by_case["canary-admin", "excepted", attribute] == [probe.BASE, probe.BASE]
        assert by_case["exception-role", "excepted", attribute] == [probe.NOT_DENIED, probe.EXPIRED]
        assert by_case["exception-role", "other", attribute] == [probe.OFF_TARGET, probe.OFF_TARGET]
        assert by_case["control-admin", "control", attribute] == [probe.NOT_DENIED, probe.NOT_DENIED]
    assert by_case["canary-admin", "excepted", "SourceDestCheck"] == [probe.NOT_DENIED, probe.NOT_DENIED]
    assert len(by_case) == len(probe.CASES) == 9


class _Organizations:
    """list_targets_for_policy, one target per page."""

    def __init__(self, *target_ids):
        self.target_ids = target_ids

    def get_paginator(self, operation):
        assert operation == "list_targets_for_policy"
        return self

    def paginate(self, PolicyId):
        return [{"Targets": [{"TargetId": target_id}]} for target_id in self.target_ids]


def test_probe_refuses_unless_the_scp_is_attached_to_the_canary_target_alone(probe):
    canary = "ou-xxxx-xxxxxxxx"
    assert probe.target_error(_Organizations(canary), "p-example", canary) is None
    assert probe.target_error(_Organizations(), "p-example", canary)
    assert probe.target_error(_Organizations("r-xxxx"), "p-example", canary)
    # The extra target is on the second page.
    assert probe.target_error(_Organizations(canary, "444455556666"), "p-example", canary)


def test_probe_refuses_a_profile_in_the_wrong_account(probe):
    out = {"management_account_id": "111111111111", "canary_account_id": ACCOUNT, "control_account_id": OTHER_ACCOUNT}
    accounts = {"management": "111111111111", "canary": ACCOUNT, "control": OTHER_ACCOUNT}
    assert probe.account_error(accounts, out) is None
    for name in accounts:
        assert probe.account_error({**accounts, name: "999999999999"}, out)
