"""AI/ML guardrail JSON evaluated with AWS GovCloud (US) principals and ARNs.

The module and the JSON use arn:* everywhere, so these cases check that each
policy still allows and denies the right GovCloud requests. Model and profile
names are ones offered in us-gov-west-1 (checked 2026-12-07). The
bedrock-mantle cases run in the commercial partition too, and their model
IDs come from AWS documentation, not from a Region's model list.
"""

import json
from pathlib import Path

import pytest

from guardrails_tools.iam_eval import Decision, Request, scp_decision

ACCOUNT = "111122223333"
ORG = "o-exampleorg1"
POLICIES = Path(__file__).parents[1] / "policies/ai-ml-guardrails"
WORKLOAD = f"arn:aws-us-gov:sts::{ACCOUNT}:assumed-role/app-deployer/session"
PROFILE = f"arn:aws-us-gov:bedrock:us-gov-west-1:{ACCOUNT}:inference-profile/"
CLAUDE = "anthropic.claude-sonnet-4-5-20250929-v1:0"


def policy(name, **replace):
    text = (POLICIES / f"{name}.json").read_text()
    for old, new in replace.items():
        text = text.replace(old, new)
    return json.loads(text)


def req(action, resource="*", principal=WORKLOAD, region="us-gov-west-1", **extra):
    context = {"aws:PrincipalArn": principal, "aws:RequestedRegion": region, "aws:PrincipalAccount": ACCOUNT}
    return Request(action, resource, {**context, "aws:PrincipalType": "AssumedRole", **extra})


def model(model_id, region="us-gov-west-1"):
    return f"arn:aws-us-gov:bedrock:{region}::foundation-model/{model_id}"


@pytest.mark.parametrize(
    ("principal", "principal_type", "expected"),
    [
        (f"arn:aws-us-gov:iam::{ACCOUNT}:user/leaked", "User", Decision.EXPLICIT_DENY),
        (f"arn:aws-us-gov:sts::{ACCOUNT}:federated-user/leaked", "FederatedUser", Decision.EXPLICIT_DENY),
        (WORKLOAD, "AssumedRole", Decision.ALLOW),
    ],
)
def test_long_term_credentials_deny_in_govcloud(principal, principal_type, expected):
    request = req("bedrock:InvokeModel", principal=principal, **{"aws:PrincipalType": principal_type})
    assert scp_decision([policy("deny-bedrock-long-term-credentials")], request) is expected


@pytest.mark.parametrize(
    ("resource", "expected"),
    [
        (model("amazon.titan-embed-text-v2:0"), Decision.ALLOW),
        (model(CLAUDE), Decision.ALLOW),
        # A us-gov.* profile also authorizes the model in its destination Region.
        (model(CLAUDE, "us-gov-east-1"), Decision.ALLOW),
        (PROFILE + "us-gov." + CLAUDE, Decision.ALLOW),
        (model("meta.llama3-70b-instruct-v1:0"), Decision.EXPLICIT_DENY),
        (model("amazon.nova-pro-v1:0", "us-gov-east-1"), Decision.EXPLICIT_DENY),
    ],
)
def test_model_allow_list_in_govcloud(resource, expected):
    allow_list = policy(
        "restrict-bedrock-foundation-models",
        REPLACE_WITH_ALLOWED_MODEL_PATTERN_1="anthropic.claude*",
        REPLACE_WITH_ALLOWED_MODEL_PATTERN_2="amazon.titan*",
    )
    assert scp_decision([allow_list], req("bedrock:InvokeModel", resource)) is expected


@pytest.mark.parametrize(("partition", "region"), [("aws", "us-east-1"), ("aws-us-gov", "us-gov-west-1")])
@pytest.mark.parametrize(
    ("model_id", "action", "expected"),
    [
        ("openai.gpt-oss-120b", "CreateInference", Decision.ALLOW),
        ("anthropic.claude-haiku-4-5", "CountTokens", Decision.ALLOW),
        ("openai.gpt-oss-120b", "CreateFineTuningJob", Decision.ALLOW),
        ("openai.gpt-5.4", "CreateInference", Decision.EXPLICIT_DENY),
        ("openai.gpt-5.4", "CountTokens", Decision.EXPLICIT_DENY),
        ("openai.gpt-5.4", "CreateFineTuningJob", Decision.EXPLICIT_DENY),
        # Matches the bedrock-runtime list only: the two lists are separate.
        ("amazon.titan-example", "CreateInference", Decision.EXPLICIT_DENY),
        # No bedrock-mantle:Model in the request.
        (None, "CreateInference", Decision.EXPLICIT_DENY),
        (None, "CountTokens", Decision.EXPLICIT_DENY),
        (None, "CreateFineTuningJob", Decision.EXPLICIT_DENY),
        # Actions that never carry the key must keep working.
        (None, "ListModels", Decision.ALLOW),
        (None, "GetInference", Decision.ALLOW),
        (None, "CallWithBearerToken", Decision.ALLOW),
    ],
)
def test_mantle_model_allow_list(partition, region, model_id, action, expected):
    allow_list = policy(
        "restrict-bedrock-foundation-models",
        REPLACE_WITH_ALLOWED_MODEL_PATTERN_1="anthropic.claude*",
        REPLACE_WITH_ALLOWED_MODEL_PATTERN_2="amazon.titan*",
        REPLACE_WITH_ALLOWED_MANTLE_MODEL_PATTERN_1="anthropic.claude*",
        REPLACE_WITH_ALLOWED_MANTLE_MODEL_PATTERN_2="openai.gpt-oss-*",
    )
    request = req(
        f"bedrock-mantle:{action}",
        f"arn:{partition}:bedrock-mantle:{region}:{ACCOUNT}:project/default",
        principal=f"arn:{partition}:sts::{ACCOUNT}:assumed-role/app-deployer/session",
        region=region,
        **({"bedrock-mantle:Model": model_id} if model_id else {}),
    )
    assert scp_decision([allow_list], request) is expected


@pytest.mark.parametrize(
    ("profile", "region", "expected"),
    [
        ("us-gov." + CLAUDE, "us-gov-west-1", Decision.ALLOW),
        # No global.* profiles exist in GovCloud; this checks the arn:* pattern only.
        ("global." + CLAUDE, "unspecified", Decision.EXPLICIT_DENY),
    ],
)
def test_global_profile_deny_in_govcloud(profile, region, expected):
    request = req("bedrock:InvokeModel", region=region, **{"bedrock:InferenceProfileArn": PROFILE + profile})
    assert scp_decision([policy("deny-bedrock-global-cross-region-inference")], request) is expected


OWN_BUCKET = f"arn:aws-us-gov:s3:::sagemaker-us-gov-west-1-{ACCOUNT}"


@pytest.mark.parametrize(
    ("action", "resource", "resource_org", "expected"),
    [
        ("s3:PutObject", f"{OWN_BUCKET}/train/code.tar.gz", ORG, Decision.ALLOW),
        ("s3:PutObject", f"{OWN_BUCKET}/train/code.tar.gz", "o-attacker000", Decision.EXPLICIT_DENY),
        ("s3:GetObject", f"{OWN_BUCKET}/train/code.tar.gz", None, Decision.EXPLICIT_DENY),
        # HeadBucket on a bucket that does not exist yet has no aws:ResourceOrgID,
        # so it is denied: create the default bucket before enabling (module README).
        ("s3:ListBucket", OWN_BUCKET, None, Decision.EXPLICIT_DENY),
        ("s3:GetObject", "arn:aws-us-gov:s3:::sagemaker-sample-files/data.csv", None, Decision.ALLOW),
    ],
)
def test_default_bucket_deny_in_govcloud(action, resource, resource_org, expected):
    extra = {"aws:PrincipalOrgID": ORG}
    if resource_org:
        extra["aws:ResourceOrgID"] = resource_org
    request = req(action, resource, **extra)
    assert scp_decision([policy("deny-sagemaker-default-bucket-outside-org")], request) is expected
