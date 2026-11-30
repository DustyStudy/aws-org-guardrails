"""Conventions the Terraform sources keep, checked as text: no plan needed."""

import re
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
AWS_PROVIDER = re.compile(r'source\s*=\s*"hashicorp/aws"\s*version\s*=\s*"([^"]+)"')
EXAMPLES = sorted(ROOT.glob("examples/*/main.tf"))


def _id(path):
    return str(path.relative_to(ROOT))


@pytest.mark.parametrize("path", [*sorted(ROOT.glob("modules/*/versions.tf")), *EXAMPLES], ids=_id)
def test_aws_provider_is_capped_below_the_next_major(path):
    constraints = AWS_PROVIDER.findall(path.read_text())

    # modules/policies only renders JSON and requires no provider.
    assert all("< 7.0" in c for c in constraints), constraints


@pytest.mark.parametrize("path", EXAMPLES, ids=_id)
def test_examples_do_not_hard_code_the_partition(path):
    code = [line for line in path.read_text().splitlines() if not line.lstrip().startswith("#")]

    assert [line for line in code if re.search(r"arn:aws(-us-gov|-cn)?:", line)] == []
