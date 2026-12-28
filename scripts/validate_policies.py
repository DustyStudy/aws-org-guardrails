"""Validate the rendered policies with IAM Access Analyzer.

The pytest suite checks behavior with a local evaluator. This script asks AWS
itself: it sends each rendered SCP (as SERVICE_CONTROL_POLICY) and the
permissions boundary (as IDENTITY_POLICY) to Access Analyzer's ValidatePolicy
API, which checks grammar, unknown actions and condition keys, and security
warnings. ValidatePolicy is read-only and does not need an analyzer.

The policies are rendered twice, with the module defaults and with every
opt-in statement on (see ``all_options``), so no statement goes unchecked.

Usage (needs AWS credentials with access-analyzer:ValidatePolicy):

    pip install --require-hashes -r requirements-validate.txt
    python scripts/validate_policies.py                      # commercial
    python scripts/validate_policies.py --partition aws-us-gov --region us-gov-west-1

Exits 1 if any policy has an ERROR or SECURITY_WARNING finding.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import boto3
from botocore.config import Config

from guardrails_tools.render import render

BLOCKING = {"ERROR", "SECURITY_WARNING"}


def all_options(partition: str) -> dict:
    """Every opt-in variable of the policies module, switched on. A test keeps
    this in step with the variables tests/fixtures/render passes through."""
    iam = f"arn:{partition}:iam::*"
    return {
        "deny_service_specific_credentials": True,
        "deny_ses_to_iam_users": True,
        "ses_iam_user_exempt_principal_arns": [f"{iam}:user/ses-smtp-*"],
        # Documentation address ranges.
        "third_party_vendor_networks": {
            "Fireworks": {
                "principal_arns": [f"{iam}:role/vendor-fireworks-*", f"{iam}:user/vendor-fireworks-*"],
                "source_cidrs": ["203.0.113.0/24", "2001:db8::/32"],
            }
        },
        "deny_instance_credentials_outside_vpc": True,
        "instance_credential_egress_cidrs": ["203.0.113.0/24", "2001:db8::/32"],
        "require_imds_hop_limit_one": True,
        "deny_athena_results_bucket_outside_org": True,
        "deny_emr_log_bucket_outside_org": True,
        "deny_tagged_kms_keys_off_org_network": True,
        "deny_instance_protection_changes": True,
        "instance_protection_exempt_principal_arns": [f"{iam}:role/security-platform-deploy"],
        "deny_backup_destruction": True,
        "backup_destruction_exempt_principal_arns": [f"{iam}:role/security-backup"],
        "deny_session_manager_preferences_changes": True,
        "session_manager_preferences_exempt_principal_arns": [f"{iam}:role/security-ssm"],
    }


def validate(client, name: str, document: dict, policy_type: str) -> int:
    findings = []
    paginator = client.get_paginator("validate_policy")
    for page in paginator.paginate(policyDocument=json.dumps(document), policyType=policy_type):
        findings.extend(page["findings"])

    blocking = [f for f in findings if f["findingType"] in BLOCKING]
    status = "FAIL" if blocking else "ok"
    print(f"[{status}] {name} ({policy_type}): {len(findings)} finding(s)")
    for f in findings:
        print(f"    {f['findingType']}: {f['issueCode']}: {f['findingDetails']}")
    return len(blocking)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--partition", default="aws", choices=["aws", "aws-us-gov", "aws-cn"])
    parser.add_argument("--region", default=None, help="region for the Access Analyzer endpoint")
    args = parser.parse_args()

    # Without a matching region the profile's default would be used and a
    # GovCloud render could be validated against a commercial endpoint.
    prefix = {"aws-us-gov": "us-gov-", "aws-cn": "cn-"}.get(args.partition)
    if prefix and not (args.region or "").startswith(prefix):
        parser.error(f"--partition {args.partition} needs a --region starting with {prefix}")
    if not prefix and (args.region or "").startswith(("us-gov-", "cn-")):
        parser.error(f"--region {args.region} is not in --partition {args.partition}")

    # botocore's endpoint data lists a FIPS variant for Access Analyzer in both GovCloud regions.
    config = Config(use_fips_endpoint=True) if args.partition == "aws-us-gov" else None
    client = boto3.client("accessanalyzer", region_name=args.region, config=config)

    failures = 0
    for label, extra_vars in [("defaults", None), ("all options", all_options(args.partition))]:
        rendered = render(partition=args.partition, extra_vars=extra_vars)
        for name, doc in rendered.scps.items():
            failures += validate(client, f"scp/{name} [{label}]", doc, "SERVICE_CONTROL_POLICY")
        failures += validate(client, f"permissions-boundary [{label}]", rendered.boundary, "IDENTITY_POLICY")

    print(f"\n{failures} blocking finding(s)")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
