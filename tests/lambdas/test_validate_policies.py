"""scripts/validate_policies.py with a stubbed Access Analyzer client: nothing reaches AWS."""

import json
import re
import sys
from unittest.mock import MagicMock

import pytest

from guardrails_tools.render import FIXTURE, ROOT, render

SCRIPT = "scripts/validate_policies.py"


@pytest.fixture
def run(load_lambda, monkeypatch):
    def _run(*argv, findings=()):
        script = load_lambda(SCRIPT)
        client = MagicMock()
        paginate = client.get_paginator.return_value.paginate
        paginate.return_value = [{"findings": list(findings)}]
        script.client_kwargs = []
        monkeypatch.setattr(
            script.boto3, "client", lambda *args, **kwargs: script.client_kwargs.append(kwargs) or client
        )
        monkeypatch.setattr(sys, "argv", [SCRIPT, *argv])
        return script, script.main(), [call.kwargs for call in paginate.call_args_list]

    return _run


@pytest.mark.parametrize(
    ("partition", "region"), [("aws", "us-east-1"), ("aws-us-gov", "us-gov-west-1")], ids=["aws", "aws-us-gov"]
)
def test_default_and_all_options_renders_are_both_submitted(run, partition, region):
    script, exit_code, calls = run("--partition", partition, "--region", region)
    default = render(partition=partition)

    assert exit_code == 0
    assert len(calls) == 2 * (len(default.scps) + 1)
    scps = [json.loads(c["policyDocument"]) for c in calls if c["policyType"] == "SERVICE_CONTROL_POLICY"]
    boundaries = [json.loads(c["policyDocument"]) for c in calls if c["policyType"] == "IDENTITY_POLICY"]
    opted_in = render(partition=partition, extra_vars=script.all_options(partition))
    assert boundaries == [default.boundary, opted_in.boundary]
    for name, document in default.scps.items():
        assert document in scps
        assert opted_in.scps[name] in scps
    assert any(opted_in.scps[name] != document for name, document in default.scps.items())


@pytest.mark.parametrize(
    "argv",
    [
        ["--partition", "aws-us-gov"],
        ["--partition", "aws-us-gov", "--region", "us-east-1"],
        ["--region", "us-gov-west-1"],
        ["--partition", "aws", "--region", "us-gov-east-1"],
        ["--partition", "aws", "--region", "cn-north-1"],
        ["--partition", "aws-cn"],
        ["--partition", "aws-cn", "--region", "us-east-1"],
        ["--partition", "aws-cn", "--region", "us-gov-west-1"],
        ["--partition", "aws-us-gov", "--region", "cn-north-1"],
    ],
)
def test_partition_and_region_must_agree(run, argv, capsys):
    # A GovCloud render sent to a commercial endpoint would pass for the wrong reason.
    with pytest.raises(SystemExit) as raised:
        run(*argv)

    assert raised.value.code == 2
    assert "--region" in capsys.readouterr().err


def test_govcloud_client_uses_the_given_region_and_fips_endpoint(run):
    script, _, _ = run("--partition", "aws-us-gov", "--region", "us-gov-east-1")

    (kwargs,) = script.client_kwargs
    assert kwargs["region_name"] == "us-gov-east-1"
    assert kwargs["config"].use_fips_endpoint is True


def test_all_options_covers_every_opt_in_variable_of_the_render_fixture(load_lambda):
    declared = set(re.findall(r'^variable "(\w+)"', (FIXTURE / "main.tf").read_text(), re.MULTILINE))

    assert set(load_lambda(SCRIPT).all_options("aws")) == declared - {"partition", "allowed_regions"}


def test_all_options_covers_every_opt_in_variable_of_the_policies_module(load_lambda):
    # The fixture test above only sees variables someone already passed
    # through; this one reads the module, so a new opt-in fails here first.
    source = (ROOT / "modules/policies/variables.tf").read_text()
    blocks = dict(re.findall(r'^variable "(\w+)" \{\n(.*?)^\}', source, re.MULTILINE | re.DOTALL))
    assert len(blocks) == len(re.findall(r'^variable "', source, re.MULTILINE)), "a variable block did not parse"

    def is_opt_in(name, body):
        # Off by default. Switches that default to true (enable_region_restriction,
        # deny_iam_user_credentials) are already validated by the default render.
        switch = name.startswith(("deny_", "require_", "enable_")) and re.search(r"^  default\s*=\s*false$", body, re.M)
        return switch or name.endswith("_exempt_principal_arns") or name == "third_party_vendor_networks"

    opt_ins = {name for name, body in blocks.items() if is_opt_in(name, body)}

    assert opt_ins - set(load_lambda(SCRIPT).all_options("aws")) == set()


def test_a_blocking_finding_exits_non_zero(run):
    finding = {"findingType": "SECURITY_WARNING", "issueCode": "PASS_ROLE_WITH_STAR", "findingDetails": "too wide"}

    assert run(findings=[finding])[1] == 1
