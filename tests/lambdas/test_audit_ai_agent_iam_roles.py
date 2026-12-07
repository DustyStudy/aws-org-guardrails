import json
from unittest.mock import MagicMock

import pytest

LAMBDA = "modules/ai-agent-iam-auditor/lambda/audit_ai_agent_iam_roles.py"


def _trust(*services):
    return {"Statement": [{"Effect": "Allow", "Principal": {"Service": list(services)}, "Action": "sts:AssumeRole"}]}


def _role(name, *services):
    return {
        "RoleName": name,
        "Arn": f"arn:aws:iam::123456789012:role/{name}",
        "AssumeRolePolicyDocument": _trust(*services),
    }


def _pages(policies):
    return policies if policies and isinstance(policies[0], list) else [policies]


@pytest.fixture
def make_fn(load_lambda):
    def _make(roles, attached=None, inline=None, agents=(), **env):
        module = load_lambda(LAMBDA, SNS_TOPIC_ARN="arn:aws:sns:us-east-1:123456789012:alerts", **env)
        attached, inline = attached or {}, inline or {}
        iam = MagicMock()
        # attached[role] may be a list of policies or, to test paging, a
        # list of pages (each a list of policies).
        iam_pages = {
            "list_roles": lambda: [{"Roles": roles}],
            "list_attached_role_policies": lambda RoleName: [
                {"AttachedPolicies": page} for page in _pages(attached.get(RoleName, []))
            ],
            "list_role_policies": lambda RoleName: [{"PolicyNames": list(inline.get(RoleName, {}))}],
        }

        def iam_paginator(name):
            paginator = MagicMock()
            paginator.paginate.side_effect = iam_pages[name]
            return paginator

        iam.get_paginator.side_effect = iam_paginator
        iam.get_role_policy.side_effect = lambda RoleName, PolicyName: {"PolicyDocument": inline[RoleName][PolicyName]}
        iam.get_role.side_effect = lambda RoleName: {"Role": {"Arn": f"arn:aws:iam::123456789012:role/{RoleName}"}}

        bedrock_agent = MagicMock()
        paginators = {
            "list_agents": [{"agentSummaries": [{"agentId": a["id"], "agentName": a["id"]} for a in agents]}],
        }
        groups = {a["id"]: a["groups"] for a in agents}

        def get_paginator(name):
            paginator = MagicMock()
            if name == "list_agents":
                paginator.paginate.return_value = paginators["list_agents"]
            else:
                paginator.paginate.side_effect = lambda agentId, agentVersion: [
                    {"actionGroupSummaries": [{"actionGroupId": g, "actionGroupName": g} for g in groups[agentId]]}
                ]
            return paginator

        bedrock_agent.get_paginator.side_effect = get_paginator
        bedrock_agent.get_agent_action_group.side_effect = lambda agentId, agentVersion, actionGroupId: {
            "agentActionGroup": {"actionGroupExecutor": groups[agentId][actionGroupId]}
        }
        lambda_client = MagicMock()
        lambda_client.get_function.side_effect = lambda FunctionName: {
            "Configuration": {"Role": f"arn:aws:iam::123456789012:role/{FunctionName.rsplit(':', 1)[-1]}-role"}
        }
        module.iam, module.bedrock_agent, module.lambda_client, module.sns = (
            iam,
            bedrock_agent,
            lambda_client,
            MagicMock(),
        )
        return module

    return _make


def _flagged(fn):
    return json.loads(fn.lambda_handler({}, None)["body"])["flagged_roles"]


def test_bedrock_role_with_admin_is_flagged(make_fn):
    fn = make_fn(
        [_role("agent", "bedrock.amazonaws.com")],
        attached={
            "agent": [{"PolicyName": "AdministratorAccess", "PolicyArn": "arn:aws:iam::aws:policy/AdministratorAccess"}]
        },
    )

    assert _flagged(fn) == ["agent"]
    assert "AdministratorAccess attached" in fn.sns.publish.call_args.kwargs["Message"]


def test_non_ai_role_is_ignored_even_if_admin(make_fn):
    fn = make_fn(
        [_role("ci", "codebuild.amazonaws.com")],
        attached={
            "ci": [{"PolicyName": "AdministratorAccess", "PolicyArn": "arn:aws:iam::aws:policy/AdministratorAccess"}]
        },
    )

    assert _flagged(fn) == []
    fn.sns.publish.assert_not_called()


def test_attached_policies_on_a_later_page_are_audited(make_fn):
    admin = {"PolicyName": "AdministratorAccess", "PolicyArn": "arn:aws:iam::aws:policy/AdministratorAccess"}
    fn = make_fn([_role("agent", "bedrock.amazonaws.com")], attached={"agent": [[], [admin]]})

    assert _flagged(fn) == ["agent"]


def test_a_read_failure_marks_the_audit_incomplete(make_fn):
    from botocore.exceptions import ClientError

    fn = make_fn([_role("agent", "bedrock.amazonaws.com")])
    denied = ClientError({"Error": {"Code": "AccessDenied", "Message": "no"}}, "ListRolePolicies")
    real = fn.iam.get_paginator.side_effect

    def failing(name):
        paginator = real(name)
        if name == "list_role_policies":
            paginator.paginate.side_effect = denied
        return paginator

    fn.iam.get_paginator.side_effect = failing
    body = json.loads(fn.lambda_handler({}, None)["body"])

    assert body["flagged_roles"] == []
    assert body["complete"] is False
    assert "INCOMPLETE" in fn.sns.publish.call_args.kwargs["Subject"]


def test_a_role_listing_failure_marks_the_audit_incomplete(make_fn):
    from botocore.exceptions import ClientError

    fn = make_fn([])
    real = fn.iam.get_paginator.side_effect

    def failing(name):
        paginator = real(name)
        if name == "list_roles":
            paginator.paginate.side_effect = ClientError({"Error": {"Code": "AccessDenied"}}, "ListRoles")
        return paginator

    fn.iam.get_paginator.side_effect = failing
    body = json.loads(fn.lambda_handler({}, None)["body"])

    assert body["complete"] is False
    assert "INCOMPLETE" in fn.sns.publish.call_args.kwargs["Subject"]


def test_a_clean_run_is_marked_complete(make_fn):
    fn = make_fn([_role("agent", "bedrock.amazonaws.com")])

    assert json.loads(fn.lambda_handler({}, None)["body"])["complete"] is True
    fn.sns.publish.assert_not_called()


def test_single_statement_object_is_evaluated(make_fn):
    fn = make_fn(
        [_role("nb", "sagemaker.amazonaws.com")],
        inline={"nb": {"wide": {"Statement": {"Effect": "Allow", "Action": "s3:*", "Resource": "*"}}}},
    )

    assert _flagged(fn) == ["nb"]


def test_scoped_role_is_not_flagged(make_fn):
    fn = make_fn(
        [_role("nb", "sagemaker.amazonaws.com")],
        inline={
            "nb": {
                "ok": {"Statement": [{"Effect": "Allow", "Action": "s3:GetObject", "Resource": "arn:aws:s3:::data/*"}]}
            }
        },
    )

    assert _flagged(fn) == []


def test_action_group_lambda_role_is_found_and_flagged(make_fn):
    fn = make_fn(
        [],
        inline={"tool-role": {"p": {"Statement": [{"Effect": "Allow", "Action": "iam:*", "Resource": "*"}]}}},
        agents=[{"id": "a1", "groups": {"g1": {"lambda": "arn:aws:lambda:us-east-1:123456789012:function:tool"}}}],
    )

    assert _flagged(fn) == ["tool-role"]
    assert "action group 'g1'" in fn.sns.publish.call_args.kwargs["Message"]


def test_return_of_control_action_groups_are_skipped(make_fn):
    fn = make_fn([], agents=[{"id": "a1", "groups": {"g1": {"customControl": "RETURN_CONTROL"}}}])

    assert _flagged(fn) == []
    fn.lambda_client.get_function.assert_not_called()


def test_action_group_scan_can_be_disabled(make_fn):
    fn = make_fn(
        [],
        agents=[{"id": "a1", "groups": {"g1": {"lambda": "arn:aws:lambda:us-east-1:123456789012:function:tool"}}}],
        CHECK_BEDROCK_AGENT_ACTION_GROUPS="false",
    )

    fn.lambda_handler({}, None)

    fn.bedrock_agent.get_paginator.assert_not_called()


def test_role_found_both_ways_is_reported_once(make_fn):
    fn = make_fn(
        [_role("tool-role", "bedrock.amazonaws.com")],
        inline={"tool-role": {"p": {"Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}]}}},
        agents=[{"id": "a1", "groups": {"g1": {"lambda": "arn:aws:lambda:us-east-1:123456789012:function:tool"}}}],
    )

    assert _flagged(fn) == ["tool-role"]


AGENTCORE = "bedrock-agentcore.amazonaws.com"


def _agentcore_role(statement):
    return {"roles": [_role("agent", AGENTCORE)], "inline": {"agent": {"p": {"Statement": [statement]}}}}


@pytest.mark.parametrize(
    ("action", "resource"),
    [
        ("bedrock-agentcore:InvokeAgentRuntime", "arn:aws:bedrock-agentcore:us-east-1:123456789012:runtime/*"),
        (["bedrock-agentcore:ListEvents", "bedrock-agentcore:CreateEvent"], "arn:aws:bedrock-agentcore:*:*:memory/*"),
        ("bedrock-agentcore:Get*", "*"),
        ("secretsmanager:GetSecretValue", "arn:aws:secretsmanager:us-east-1:123456789012:secret:*"),
    ],
)
def test_agentcore_role_reaching_every_agent_is_flagged(make_fn, action, resource):
    fn = make_fn(**_agentcore_role({"Effect": "Allow", "Action": action, "Resource": resource}))

    assert _flagged(fn) == ["agent"]
    assert "every resource of its type" in fn.sns.publish.call_args.kwargs["Message"]


@pytest.mark.parametrize(
    "statement",
    [
        {"Action": "secretsmanager:GetSecretValue", "NotResource": "arn:aws:s3:::excluded"},
        {
            "NotAction": "bedrock-agentcore:DeleteMemory",
            "Resource": "arn:aws:bedrock-agentcore:us-east-1:123456789012:memory/*",
        },
    ],
)
def test_not_resource_and_not_action_grants_are_flagged(make_fn, statement):
    fn = make_fn(**_agentcore_role({"Effect": "Allow", **statement}))

    assert _flagged(fn) == ["agent"]


def test_not_action_that_excludes_the_sensitive_actions_is_not_flagged(make_fn):
    statement = {
        "Effect": "Allow",
        "NotAction": ["bedrock-agentcore:*", "secretsmanager:*"],
        "Resource": "arn:aws:bedrock-agentcore:us-east-1:123456789012:memory/*",
    }
    fn = make_fn(**_agentcore_role(statement))

    assert _flagged(fn) == []


@pytest.mark.parametrize(
    ("action", "resource"),
    [
        ("bedrock-agentcore:InvokeAgentRuntime", "arn:aws:bedrock-agentcore:us-east-1:123456789012:runtime/mine-*"),
        ("secretsmanager:GetSecretValue", "arn:aws:secretsmanager:us-east-1:123456789012:secret:agent/*"),
        # A wide ARN from another service doesn't make the secret unscoped.
        (
            ["logs:DescribeLogGroups", "secretsmanager:GetSecretValue"],
            [
                "arn:aws:logs:us-east-1:123456789012:log-group:*",
                "arn:aws:secretsmanager:us-east-1:123456789012:secret:agent-AbCdEf",
            ],
        ),
    ],
)
def test_agentcore_role_scoped_to_its_own_agent_is_not_flagged(make_fn, action, resource):
    fn = make_fn(**_agentcore_role({"Effect": "Allow", "Action": action, "Resource": resource}))

    assert _flagged(fn) == []


def test_managed_policy_document_is_evaluated(make_fn):
    fn = make_fn(
        [_role("agent", "bedrock.amazonaws.com")],
        attached={"agent": [{"PolicyName": "tools", "PolicyArn": "arn:aws:iam::123456789012:policy/tools"}]},
    )
    fn.iam.get_policy.return_value = {"Policy": {"DefaultVersionId": "v3"}}
    fn.iam.get_policy_version.return_value = {
        "PolicyVersion": {
            "Document": {"Statement": [{"Sid": "Wide", "Effect": "Allow", "Action": "*", "Resource": "*"}]}
        }
    }

    assert _flagged(fn) == ["agent"]
    fn.iam.get_policy_version.assert_called_once_with(
        PolicyArn="arn:aws:iam::123456789012:policy/tools", VersionId="v3"
    )
    assert "[managed policy tools] Wide" in fn.sns.publish.call_args.kwargs["Message"]


WIDE_OPEN = {"p": {"Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}]}}


def test_unreachable_bedrock_agent_endpoint_keeps_the_trust_path_findings(make_fn):
    # A region without a bedrock-agent endpoint raises this, which is not a ClientError.
    from botocore.exceptions import EndpointConnectionError

    fn = make_fn([_role("agent", "bedrock.amazonaws.com")], inline={"agent": WIDE_OPEN})
    paginator = MagicMock()
    paginator.paginate.side_effect = EndpointConnectionError(endpoint_url="https://bedrock-agent.example")
    fn.bedrock_agent.get_paginator.side_effect = None
    fn.bedrock_agent.get_paginator.return_value = paginator

    body = json.loads(fn.lambda_handler({}, None)["body"])

    assert body["flagged_roles"] == ["agent"]
    assert body["complete"] is False
    findings, gaps = (call.kwargs for call in fn.sns.publish.call_args_list)
    assert "full wildcard action" in findings["Message"]
    assert "INCOMPLETE" in gaps["Subject"]
    assert "Failed to list Bedrock Agents" in gaps["Message"]


def test_a_failed_notification_fails_the_invocation(make_fn):
    from botocore.exceptions import ClientError

    fn = make_fn([_role("agent", "bedrock.amazonaws.com")], inline={"agent": WIDE_OPEN})
    fn.sns.publish.side_effect = ClientError({"Error": {"Code": "KMSAccessDenied", "Message": "no"}}, "Publish")

    # Raising makes the Lambda error, so its retries and dead-letter queue see it.
    with pytest.raises(ClientError):
        fn.lambda_handler({}, None)


def test_a_summary_over_the_sns_size_limit_is_truncated_with_a_note(make_fn, caplog):
    names = [f"agent-{i:04d}-{'x' * 50}" for i in range(1200)]
    fn = make_fn([_role(n, "bedrock.amazonaws.com") for n in names], inline=dict.fromkeys(names, WIDE_OPEN))

    with caplog.at_level("WARNING"):
        assert len(_flagged(fn)) == 1200

    message = fn.sns.publish.call_args.kwargs["Message"]
    assert len(message.encode()) <= 262144
    shown = message.count("\nRole: ")
    assert 0 < shown < 1200
    assert f"truncated: {1200 - shown} more finding(s)" in message
    assert "CloudWatch logs" in message
    # The roles cut from the message are still in the logs.
    assert names[-1] in caplog.text


@pytest.mark.parametrize(
    "statement",
    [
        {"Action": "iam:*", "NotResource": "arn:aws:iam::123456789012:role/unused"},
        {"Action": "iam:*", "Resource": "arn:aws:iam::*:*"},
        {"Action": "s3:*", "Resource": "arn:aws:s3:::*"},
        # GovCloud ARNs are parsed the same way.
        {"Action": "s3:*", "Resource": "arn:aws-us-gov:s3:::*"},
        {"Action": "sts:*", "Resource": "arn:aws-us-gov:iam::*:role/*"},
        # Every object in every bucket.
        {"Action": "s3:*", "Resource": "arn:aws:s3:::*/*"},
        {"Action": "s3:*", "Resource": ["arn:aws:s3:::agent-data/*", "arn:aws:s3:::*/exports/*"]},
        # sts:AssumeRole resources are IAM role ARNs.
        {"Action": "sts:*", "Resource": "arn:aws:iam::*:role/*"},
        {"Action": "kms:*", "Resource": "arn:aws:kms:*:*:key/*"},
        # A wildcard type covers every key and alias.
        {"Action": "kms:*", "Resource": "arn:aws:kms:us-east-1:123456789012:*/*"},
        {
            "Action": "IAM:*",
            "Resource": ["arn:aws:logs:us-east-1:123456789012:log-group:mine", "arn:aws:iam::*:role/*"],
        },
    ],
)
def test_service_wildcard_on_every_resource_of_the_service_is_flagged(make_fn, statement):
    fn = make_fn(
        [_role("agent", "bedrock.amazonaws.com")],
        inline={"agent": {"p": {"Statement": [{"Effect": "Allow", **statement}]}}},
    )

    assert _flagged(fn) == ["agent"]
    assert "service-wide wildcard action" in fn.sns.publish.call_args.kwargs["Message"]


@pytest.mark.parametrize(
    "statement",
    [
        {"Action": "s3:*", "Resource": ["arn:aws:s3:::agent-data", "arn:aws:s3:::agent-data/*"]},
        {"Action": "s3:*", "Resource": "arn:aws:s3:::agent-*/*"},
        {"Action": "s3:*", "Resource": "arn:aws-us-gov:s3:::agent-data/*"},
        {"Action": "sts:*", "Resource": "arn:aws:iam::123456789012:role/agent-tool"},
        # Only sts actions are matched against IAM ARNs.
        {"Action": ["s3:*", "iam:GetRole"], "Resource": ["arn:aws:s3:::agent-data/*", "arn:aws:iam::*:role/*"]},
        {"Action": "kms:*", "Resource": "arn:aws:kms:us-east-1:123456789012:key/1234abcd-12ab-34cd-56ef-1234567890ab"},
        # A partly wildcarded type is not every resource.
        {"Action": "kms:*", "Resource": "arn:aws:kms:us-east-1:123456789012:ali*/*"},
        # A wide ARN from another service doesn't make iam:* unscoped.
        {
            "Action": ["iam:*", "logs:*"],
            "Resource": ["arn:aws:logs:*:*:*", "arn:aws:iam::123456789012:role/agent-tool"],
        },
    ],
)
def test_service_wildcard_on_named_resources_is_not_flagged(make_fn, statement):
    fn = make_fn(
        [_role("agent", "bedrock.amazonaws.com")],
        inline={"agent": {"p": {"Statement": [{"Effect": "Allow", **statement}]}}},
    )

    assert _flagged(fn) == []


def test_sensitive_wildcard_services_env_is_case_insensitive(make_fn):
    fn = make_fn(
        [_role("agent", "bedrock.amazonaws.com")],
        inline={"agent": {"p": {"Statement": [{"Effect": "Allow", "Action": "iam:*", "Resource": "*"}]}}},
        SENSITIVE_WILDCARD_SERVICES="IAM, S3",
    )

    assert _flagged(fn) == ["agent"]
