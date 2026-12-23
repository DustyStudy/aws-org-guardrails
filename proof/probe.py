"""Probe the live guardrails with real API calls and report what denied each one.

Every probe is chosen so that it cannot change anything when the guardrail
works, and changes as little as possible when it does not:

* EC2 calls use DryRun, so an allowed call returns DryRunOperation.
* Other calls target a resource that does not exist (a trail, recorder or
  user named guardrails-probe-*), so an allowed call fails with NotFound.
* The two probes that create an IAM role clean up after themselves.

AWS says which policy type denied a request: other services name it in the
AccessDenied message ("... with an explicit deny in a service control
policy"); EC2 returns an encoded message that sts:DecodeAuthorizationMessage
turns into the matched statement. Each result is classified as scp,
boundary or not-denied, and compared with what the guardrails promise.

Usage:
    python proof/probe.py --profile <sandbox-admin-profile> \\
        --breakglass-role <arn> --app-deployer-role <arn> --boundary-policy <arn>
Writes a Markdown table to stdout with account IDs replaced by 111122223333.
Exits 1 if any probe differs from its expectation.
"""

from __future__ import annotations

import argparse
import contextlib
import json
import re
import sys
from collections.abc import Callable
from dataclasses import dataclass

import boto3
from botocore.exceptions import ClientError

SCP = "scp"
BOUNDARY = "boundary"
IDENTITY = "identity policy"
NOT_DENIED = "not denied"
# Some services (Organizations, for one) deny without naming the policy type.
UNNAMED_DENY = "denied, type not named"
PROBE = "guardrails-probe"

# Regions the probes use. main() overrides them for a GovCloud run, where the
# allowed set and the denied region all sit in aws-us-gov.
REGIONS = {"home": "us-east-1", "second": "us-east-2", "denied": "eu-west-1"}
# A protected role name prefix and an existing role under it. main()
# overrides them for an organization with other names.
PROTECTED = {"prefix": "security-", "role": "security-breakglass"}

AUTH_ERRORS = {
    "AuthFailure",
    "ExpiredToken",
    "ExpiredTokenException",
    "InvalidAccessKeyId",
    "InvalidClientTokenId",
    "MissingAuthenticationToken",
    "RequestExpired",
    "InvalidSignatureException",
    "SignatureDoesNotMatch",
    "UnrecognizedClientException",
}

# The service failed or throttled the call, so the policy outcome is unknown.
TRANSIENT_ERRORS = {
    "InternalError",
    "InternalFailure",
    "InternalServerError",
    "InternalServerException",
    "ServiceUnavailable",
    "ServiceUnavailableException",
    "Throttling",
    "ThrottlingException",
    "TooManyRequestsException",
    "RequestLimitExceeded",
}

# Statement IDs in the SCP bundles that EC2 requests can match.

SCP_SIDS = {"RequireImdsV2OnLaunch", "DenyImdsDowngrade", "ProtectEbsDefaultEncryption", "DenyOutsideAllowedRegions"}


@dataclass
class Probe:
    principal: str
    description: str
    expected: str
    call: Callable[[boto3.Session], object]
    cleanup: Callable[[boto3.Session], None] | None = None


def classify(session: boto3.Session, fn: Callable[[boto3.Session], object]) -> tuple[str, str]:
    try:
        fn(session)
        return NOT_DENIED, "succeeded"
    except ClientError as err:
        code = err.response["Error"]["Code"]
        message = err.response["Error"].get("Message", "")
        if code == "DryRunOperation":
            return NOT_DENIED, "DryRunOperation (would succeed)"
        if "service control policy" in message:
            # Newer messages name the SCP; keep its ID so a row shows which one denied.
            scp_id = re.search(r"service_control_policy/(p-[0-9a-z]+)", message)
            named = f" ({scp_id.group(1)})" if scp_id else ""
            return SCP, f"{code}: explicit deny in a service control policy{named}"
        if "permissions boundary" in message:
            return BOUNDARY, f"{code}: denied by permissions boundary"
        if "explicit deny in an identity-based policy" in message:
            return IDENTITY, f"{code}: explicit deny in an identity-based policy"
        if code == "UnauthorizedOperation" and "Encoded authorization failure message" in message:
            return decode_ec2(session, message)
        if code in AUTH_ERRORS:
            # The request never reached the policy check (wrong partition or
            # region, bad signature), so it proves nothing either way.
            return "not evaluated", f"{code}: {message[:120]}"
        if code == "AccessDeniedException" and "access to the model" in message:
            # Bedrock model access (entitlement) is not enabled in the account.
            # Bedrock authorizes before it checks the grant: in run 4 an SCP-denied
            # model that also had no grant returned the SCP deny, not this error.
            return NOT_DENIED, f"{code}: model access not enabled (passed the policies)"
        if code in TRANSIENT_ERRORS:
            # Throttled or failed inside AWS: the outcome is unknown, so it must not count as allowed.
            return "not evaluated", f"{code}: {message[:120]}"
        if code in ("AccessDenied", "AccessDeniedException"):
            return UNNAMED_DENY, f"{code}: {message[:120]}"
        return NOT_DENIED, f"{code} (reached the service; not denied by policy)"


def decode_ec2(session: boto3.Session, message: str) -> tuple[str, str]:
    # EC2 hides the reason in an encoded message. The decoded form lists the
    # statements that matched, so a match on one of our SCP Sids identifies it.
    encoded = message.split("Encoded authorization failure message:", 1)[1].strip()
    decoded = json.loads(session.client("sts").decode_authorization_message(EncodedMessage=encoded)["DecodedMessage"])
    sids = sorted({s.get("statementId", "?") for s in decoded.get("matchedStatements", {}).get("items", [])})
    if decoded.get("explicitDeny") and set(sids) & SCP_SIDS:
        return SCP, f"UnauthorizedOperation: SCP statement {', '.join(sids)}"
    return "other deny", f"UnauthorizedOperation: explicitDeny={decoded.get('explicitDeny')} {', '.join(sids)}"


def assume(base: boto3.Session, role_arn: str) -> boto3.Session:
    creds = base.client("sts").assume_role(RoleArn=role_arn, RoleSessionName=PROBE)["Credentials"]
    return boto3.Session(
        aws_access_key_id=creds["AccessKeyId"],
        aws_secret_access_key=creds["SecretAccessKey"],
        aws_session_token=creds["SessionToken"],
        region_name=REGIONS["home"],
    )


def trust_policy(account_id: str) -> str:
    return json.dumps(
        {
            "Version": "2012-10-17",
            "Statement": [
                # A bare account ID is the account root in any partition.
                {"Effect": "Allow", "Principal": {"AWS": account_id}, "Action": "sts:AssumeRole"}
            ],
        }
    )


def refuse_existing(session: boto3.Session, roles: list[str] = (), users: list[str] = ()) -> None:
    """Stop before any probe if a name the probes create (and later delete) is already taken."""
    iam = session.client("iam")
    taken = []
    for kind, names, get in (("role", roles, iam.get_role), ("user", users, iam.get_user)):
        for name in names:
            with contextlib.suppress(iam.exceptions.NoSuchEntityException):
                get(**{f"{kind.capitalize()}Name": name})
                taken.append(f"{kind} {name}")
    if taken:
        sys.exit(f"refusing to run: {', '.join(taken)} already exist(s), and cleanup would delete it")


def delete_role_if_exists(name: str) -> Callable[[boto3.Session], None]:
    def cleanup(session: boto3.Session) -> None:
        with contextlib.suppress(ClientError):
            session.client("iam").delete_role(RoleName=name)

    return cleanup


def put_same_public_access_block(session: boto3.Session, account_id: str) -> None:
    """Write the current setting back (every block on if unset), so an allowed call opens nothing."""
    s3 = session.client("s3control")
    try:
        config = s3.get_public_access_block(AccountId=account_id)["PublicAccessBlockConfiguration"]
    except ClientError as err:
        if err.response["Error"]["Code"] != "NoSuchPublicAccessBlockConfiguration":
            raise
        names = ("BlockPublicAcls", "IgnorePublicAcls", "BlockPublicPolicy", "RestrictPublicBuckets")
        config = dict.fromkeys(names, True)
    s3.put_public_access_block(AccountId=account_id, PublicAccessBlockConfiguration=config)


def build_probes(
    account_id: str, boundary_arn: str, ami: str, instance_id: str | None, instance_protection: bool = False
) -> list[Probe]:
    ec2 = lambda s, region=None: s.client("ec2", region_name=region or REGIONS["home"])  # noqa: E731

    def run_instances(tokens: str) -> Callable[[boto3.Session], object]:
        return lambda s: ec2(s).run_instances(
            ImageId=ami,
            InstanceType="t3.micro",
            MinCount=1,
            MaxCount=1,
            DryRun=True,
            MetadataOptions={"HttpTokens": tokens},
        )

    probes = [
        # --- SCP: security services (workload = SSO administrator, not exempt)
        Probe("workload", "cloudtrail:StopLogging", SCP, lambda s: s.client("cloudtrail").stop_logging(Name=PROBE)),
        Probe(
            "breakglass",
            "cloudtrail:StopLogging",
            NOT_DENIED,
            lambda s: s.client("cloudtrail").stop_logging(Name=PROBE),
        ),
        Probe(
            "workload",
            "config:StopConfigurationRecorder",
            SCP,
            lambda s: s.client("config").stop_configuration_recorder(ConfigurationRecorderName=PROBE),
        ),
        Probe(
            "breakglass",
            "config:StopConfigurationRecorder",
            NOT_DENIED,
            lambda s: s.client("config").stop_configuration_recorder(ConfigurationRecorderName=PROBE),
        ),
        Probe(
            "workload",
            "guardduty:DeleteDetector",
            SCP,
            lambda s: s.client("guardduty").delete_detector(DetectorId="0" * 32),
        ),
        Probe(
            "workload",
            "access-analyzer:DeleteAnalyzer",
            SCP,
            lambda s: s.client("accessanalyzer").delete_analyzer(analyzerName=PROBE),
        ),
        # --- SCP: identity
        Probe("workload", "iam:CreateAccessKey", SCP, lambda s: s.client("iam").create_access_key(UserName=PROBE)),
        Probe(
            "breakglass",
            "iam:CreateAccessKey",
            NOT_DENIED,
            lambda s: s.client("iam").create_access_key(UserName=PROBE),
        ),
        Probe(
            "workload",
            f"iam:CreateRole {PROTECTED['prefix']}* (exempt-looking name)",
            SCP,
            lambda s: s.client("iam").create_role(
                RoleName=f"{PROTECTED['prefix']}{PROBE}", AssumeRolePolicyDocument=trust_policy(account_id)
            ),
            cleanup=delete_role_if_exists(f"{PROTECTED['prefix']}{PROBE}"),
        ),
        Probe(
            "workload",
            f"iam:UpdateAssumeRolePolicy on {PROTECTED['role']}",
            SCP,
            lambda s: s.client("iam").update_assume_role_policy(
                RoleName=PROTECTED["role"], PolicyDocument=trust_policy(account_id)
            ),
        ),
        # The Account Management API has no GovCloud endpoint.
        *(
            []
            if REGIONS["home"].startswith("us-gov-")
            else [
                Probe(
                    "workload",
                    "account:EnableRegion",
                    SCP,
                    lambda s: s.client("account").enable_region(RegionName="xx-probe-1"),
                )
            ]
        ),
        # --- SCP: data and compute
        Probe("workload", "ec2:RunInstances without IMDSv2", SCP, run_instances("optional")),
        Probe("workload", "ec2:RunInstances with IMDSv2", NOT_DENIED, run_instances("required")),
        Probe(
            "workload",
            "ec2:DisableEbsEncryptionByDefault",
            SCP,
            lambda s: ec2(s).disable_ebs_encryption_by_default(DryRun=True),
        ),
        Probe(
            "breakglass",
            "ec2:DisableEbsEncryptionByDefault",
            NOT_DENIED,
            lambda s: ec2(s).disable_ebs_encryption_by_default(DryRun=True),
        ),
        Probe(
            "workload",
            "s3:PutAccountPublicAccessBlock",
            SCP,
            lambda s: put_same_public_access_block(s, account_id),
        ),
        # --- SCP: regions
        Probe(
            "workload", f"ec2:DescribeInstances in {REGIONS['home']}", NOT_DENIED, lambda s: ec2(s).describe_instances()
        ),
        *(
            [
                Probe(
                    "workload",
                    f"ec2:DescribeInstances in {REGIONS['second']}",
                    NOT_DENIED,
                    lambda s: ec2(s, REGIONS["second"]).describe_instances(),
                )
            ]
            if REGIONS["second"]
            else []
        ),
        Probe(
            "workload",
            f"ec2:DescribeInstances in {REGIONS['denied']}",
            SCP,
            lambda s: ec2(s, REGIONS["denied"]).describe_instances(),
        ),
        Probe(
            "workload",
            f"iam:ListRoles via {REGIONS['denied']} (global service)",
            NOT_DENIED,
            lambda s: s.client("iam", region_name=REGIONS["denied"]).list_roles(MaxItems=1),
        ),
        Probe(
            "breakglass",
            f"ec2:DescribeInstances in {REGIONS['denied']}",
            NOT_DENIED,
            lambda s: ec2(s, REGIONS["denied"]).describe_instances(),
        ),
        # --- Permissions boundary (app-deployer: AdministratorAccess + boundary)
        Probe(
            "app-deployer",
            "iam:CreateRole under /workload/ with the boundary",
            NOT_DENIED,
            lambda s: s.client("iam").create_role(
                RoleName=f"{PROBE}-ok",
                Path="/workload/",
                AssumeRolePolicyDocument=trust_policy(account_id),
                PermissionsBoundary=boundary_arn,
            ),
            cleanup=delete_role_if_exists(f"{PROBE}-ok"),
        ),
        Probe(
            "app-deployer",
            "iam:CreateRole without the boundary",
            BOUNDARY,
            lambda s: s.client("iam").create_role(
                RoleName=f"{PROBE}-nob", Path="/workload/", AssumeRolePolicyDocument=trust_policy(account_id)
            ),
            cleanup=delete_role_if_exists(f"{PROBE}-nob"),
        ),
        Probe(
            "app-deployer",
            "iam:CreateRole outside /workload/",
            BOUNDARY,
            lambda s: s.client("iam").create_role(
                RoleName=f"{PROBE}-path",
                AssumeRolePolicyDocument=trust_policy(account_id),
                PermissionsBoundary=boundary_arn,
            ),
            cleanup=delete_role_if_exists(f"{PROBE}-path"),
        ),
        Probe(
            "app-deployer",
            "iam:DeleteRolePermissionsBoundary on itself",
            BOUNDARY,
            lambda s: s.client("iam").delete_role_permissions_boundary(RoleName="app-deployer"),
        ),
        Probe(
            "app-deployer",
            "iam:CreatePolicyVersion on the boundary policy",
            BOUNDARY,
            lambda s: s.client("iam").create_policy_version(
                PolicyArn=boundary_arn,
                PolicyDocument=json.dumps(
                    {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}]}
                ),
            ),
        ),
        Probe(
            "app-deployer",
            "organizations:DescribeOrganization",
            UNNAMED_DENY,
            lambda s: s.client("organizations").describe_organization(),
        ),
        Probe(
            "workload",
            "organizations:DescribeOrganization",
            NOT_DENIED,
            lambda s: s.client("organizations").describe_organization(),
        ),
        Probe("app-deployer", "s3:ListAllMyBuckets", NOT_DENIED, lambda s: s.client("s3").list_buckets()),
    ]
    if instance_id:
        # EC2 checks that the instance exists before it checks authorization,
        # so this rule can only be probed against a real instance.
        def downgrade(s: boto3.Session) -> object:
            return ec2(s).modify_instance_metadata_options(InstanceId=instance_id, HttpTokens="optional", DryRun=True)

        probes += [
            Probe("workload", "ec2:ModifyInstanceMetadataOptions (IMDSv1 downgrade)", SCP, downgrade),
            Probe("breakglass", "ec2:ModifyInstanceMetadataOptions (IMDSv1 downgrade)", NOT_DENIED, downgrade),
        ]
    if instance_id and instance_protection:
        # ModifyInstanceAttribute takes the attribute in two request forms;
        # each guardrail statement keys on one of them.
        def modify(**kwargs: object) -> Callable[[boto3.Session], object]:
            return lambda s: ec2(s).modify_instance_attribute(InstanceId=instance_id, DryRun=True, **kwargs)

        protect = modify(DisableApiTermination={"Value": True})
        protect_named = modify(Attribute="disableApiTermination", Value="true")
        stop_protect = modify(DisableApiStop={"Value": True})
        source_dest = modify(SourceDestCheck={"Value": True})
        probes += [
            Probe("workload", "ec2:ModifyInstanceAttribute DisableApiTermination", SCP, protect),
            Probe("workload", "ec2:ModifyInstanceAttribute Attribute=disableApiTermination", SCP, protect_named),
            Probe("workload", "ec2:ModifyInstanceAttribute DisableApiStop", SCP, stop_protect),
            Probe("workload", "ec2:ModifyInstanceAttribute SourceDestCheck", NOT_DENIED, source_dest),
            Probe("breakglass", "ec2:ModifyInstanceAttribute DisableApiTermination", NOT_DENIED, protect),
        ]
    return probes


def launch_instance(session: boto3.Session, ami: str) -> str:
    """Launch the smallest instance with IMDSv2 required (itself a guardrail probe)."""
    client = session.client("ec2")
    reservation = client.run_instances(
        ImageId=ami,
        InstanceType="t3.nano",
        MinCount=1,
        MaxCount=1,
        MetadataOptions={"HttpTokens": "required"},
        TagSpecifications=[{"ResourceType": "instance", "Tags": [{"Key": "Name", "Value": PROBE}]}],
    )
    instance_id = reservation["Instances"][0]["InstanceId"]
    client.get_waiter("instance_exists").wait(InstanceIds=[instance_id])
    return instance_id


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--profile", required=True)
    parser.add_argument("--breakglass-role", help="exempt role to assume; omit when --profile is itself exempt")
    parser.add_argument(
        "--workload-role", help="non-exempt role to assume as 'workload'; omit when --profile is not exempt"
    )
    parser.add_argument("--protected-prefix", default=PROTECTED["prefix"], help="a protected role name prefix")
    parser.add_argument("--protected-role", default=PROTECTED["role"], help="an existing role under that prefix")
    parser.add_argument("--region", default=REGIONS["home"], help="allowed region the probes run in")
    parser.add_argument("--second-region", default=REGIONS["second"], help="another allowed region; empty to skip")
    parser.add_argument("--denied-region", default=REGIONS["denied"], help="a region the SCPs deny")
    parser.add_argument("--app-deployer-role", required=True)
    parser.add_argument("--boundary-policy", required=True)
    parser.add_argument(
        "--launch-instance",
        action="store_true",
        help="launch a t3.nano (IMDSv2) to probe ModifyInstanceMetadataOptions, then terminate it",
    )
    parser.add_argument(
        "--instance-protection",
        action="store_true",
        help="with --launch-instance, also probe deny_instance_protection_changes (apply proof/ with it on first)",
    )
    args = parser.parse_args()

    if bool(args.breakglass_role) == bool(args.workload_role):
        parser.error("give exactly one of --breakglass-role and --workload-role")
    REGIONS.update(home=args.region, second=args.second_region, denied=args.denied_region)
    PROTECTED.update(prefix=args.protected_prefix, role=args.protected_role)
    base = boto3.Session(profile_name=args.profile, region_name=REGIONS["home"])
    account_id = base.client("sts").get_caller_identity()["Account"]
    ami = base.client("ssm").get_parameter(
        Name="/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64"
    )["Parameter"]["Value"]

    sessions = {
        # GovCloud run: the SSO admin profile is exempt, so it is break-glass
        # and the non-exempt workload principal is an assumed role.
        "workload": assume(base, args.workload_role) if args.workload_role else base,
        "breakglass": assume(base, args.breakglass_role) if args.breakglass_role else base,
        "app-deployer": assume(base, args.app_deployer_role),
    }

    refuse_existing(base, roles=[f"{PROTECTED['prefix']}{PROBE}", f"{PROBE}-ok", f"{PROBE}-nob", f"{PROBE}-path"])
    instance_id = launch_instance(base, ami) if args.launch_instance else None
    rows, failures = [], 0
    try:
        for probe in build_probes(account_id, args.boundary_policy, ami, instance_id, args.instance_protection):
            session = sessions[probe.principal]
            actual, detail = classify(session, probe.call)
            if probe.cleanup:
                probe.cleanup(sessions["breakglass"])
            ok = actual == probe.expected
            failures += not ok
            rows.append(
                (probe.principal, probe.description, probe.expected, actual, detail, "pass" if ok else "**FAIL**")
            )
    finally:
        if instance_id:
            base.client("ec2").terminate_instances(InstanceIds=[instance_id])
            print(f"terminated probe instance {instance_id[:5]}...", file=sys.stderr)

    print("| Principal | Request | Expected | Result | Detail | |")
    print("|---|---|---|---|---|---|")
    for row in rows:
        line = "| " + " | ".join(row) + " |"
        print(re.sub(r"\b\d{12}\b", "111122223333", line))
    print(f"\n{len(rows) - failures}/{len(rows)} probes matched their expectation.")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
