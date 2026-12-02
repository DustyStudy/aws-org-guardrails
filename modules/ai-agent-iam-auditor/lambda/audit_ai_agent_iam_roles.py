"""
Scans every IAM role's trust policy for AI/agent service principals
(Bedrock, SageMaker, Amazon Q, etc.) and, separately, discovers the
Lambda execution roles behind every Bedrock Agent's action groups - and
for any matching role, checks its attached and inline policies for
overly-broad grants: full admin, a service-wide wildcard on a sensitive
service or a cross-agent or secret-reading action on every resource of
a type, or the AdministratorAccess managed policy. Publishes a summary
to SNS; if that fails the invocation fails, so Lambda retries it and
then sends the event to the dead-letter queue. Detective only - no remediation,
since automatically stripping a role's permissions could break its
intended function; a human should review and right-size these roles
deliberately.

The risk this targets: agentic AI workflows often get built by handing
broad permissions "to get it working," since the workload may need to
call many different APIs depending on what task it's given. That's a
much larger blast radius than a human operator with the same role,
because the agent can be steered (via prompt injection or just bad task
design) into calling any API the role permits, at machine speed, without
a human in the loop to notice something's wrong.

Two distinct discovery paths, because they catch different roles:

1. Trust-policy scan: any IAM role whose trust policy names an AI/agent
   service principal directly (the role Bedrock/SageMaker/Q itself
   assumes to run inference or manage a resource).
2. Bedrock Agent action-group scan: a Bedrock Agent's *own* role is often
   fairly narrow, but each action group hands real execution off to a
   separate Lambda function - and that Lambda's execution role is
   trusted by lambda.amazonaws.com, not Bedrock, so it's invisible to
   the trust-policy scan even though it's what actually runs when the
   agent decides to act. This is usually the higher-risk role of the two.
   Only the DRAFT version of each agent's action groups is checked - a
   known scope limitation, see the README.

Env vars:
  SNS_TOPIC_ARN               - where to send the audit summary
  AI_SERVICE_PRINCIPALS       - comma-separated list of trust-policy
                                service principals to treat as "AI/agent"
                                roles (default covers Bedrock, Bedrock
                                AgentCore, SageMaker, Amazon Q)
  SENSITIVE_WILDCARD_SERVICES - comma-separated list of IAM service
                                prefixes, in any case, where "<service>:*"
                                is flagged when allowed on every resource
                                of a type ("*", "arn:aws:s3:::*", "key/*")
                                or with NotResource (default: iam, ec2,
                                s3, kms, organizations, sts)
  SENSITIVE_UNSCOPED_ACTIONS  - comma-separated list of actions flagged
                                when allowed on every resource of their
                                type ("*", "runtime/*", "secret:*"). The
                                defaults are the actions that let one
                                Bedrock AgentCore agent's role reach
                                every other agent in the account:
                                https://labs.zenity.io/post/agentcorruption-one-role-to-rule-them-all
  CHECK_BEDROCK_AGENT_ACTION_GROUPS - "true"/"false" - enable the Bedrock
                                Agent action-group Lambda discovery path
                                (default "true")
"""

import json
import logging
import os
import re
from fnmatch import fnmatchcase

import boto3
from botocore.exceptions import BotoCoreError, ClientError

logger = logging.getLogger()
logger.setLevel(os.environ.get("LOG_LEVEL", "INFO"))

iam = boto3.client("iam")
sns = boto3.client("sns")
lambda_client = boto3.client("lambda")
bedrock_agent = boto3.client("bedrock-agent")

SNS_TOPIC_ARN = os.environ.get("SNS_TOPIC_ARN")
AI_SERVICE_PRINCIPALS = [
    s.strip()
    for s in os.environ.get(
        "AI_SERVICE_PRINCIPALS",
        "bedrock.amazonaws.com,bedrock-agentcore.amazonaws.com,sagemaker.amazonaws.com,"
        "q.amazonaws.com,qbusiness.amazonaws.com",
    ).split(",")
    if s.strip()
]
SENSITIVE_WILDCARD_SERVICES = [
    s.strip().lower()
    for s in os.environ.get("SENSITIVE_WILDCARD_SERVICES", "iam,ec2,s3,kms,organizations,sts").split(",")
    if s.strip()
]
SENSITIVE_UNSCOPED_ACTIONS = [
    s.strip()
    for s in os.environ.get(
        "SENSITIVE_UNSCOPED_ACTIONS",
        "bedrock-agentcore:InvokeAgentRuntime,bedrock-agentcore:ListEvents,bedrock-agentcore:CreateEvent,"
        "bedrock-agentcore:GetResourceApiKey,secretsmanager:GetSecretValue",
    ).split(",")
    if s.strip()
]
# A resource part that names a type and nothing else ("runtime/*",
# "secret:*", or "*/*" for any type) covers every resource of that type.
TYPE_WIDE_RESOURCE = re.compile("([A-Za-z0-9_-]+|[*])[/:][*]")
CHECK_BEDROCK_AGENT_ACTION_GROUPS = os.environ.get("CHECK_BEDROCK_AGENT_ACTION_GROUPS", "true").lower() == "true"
ADMIN_POLICY_ARN_SUFFIX = "/AdministratorAccess"
# A failed read, API error or not: botocore raises BotoCoreError when, say,
# the region has no bedrock-agent endpoint. Either is a gap, not a crash that
# would discard the findings already collected.
READ_ERRORS = (ClientError, BotoCoreError)
SNS_MAX_MESSAGE_BYTES = 262144

# What this run could not read. Reset per invocation; a non-empty list means
# a clean result is not proof that nothing is over-permissioned.
_gaps = []


def _record_gap(message, *args):
    logger.exception(message, *args)
    _gaps.append(message % args)


def _notify(subject, message):
    if not SNS_TOPIC_ARN:
        logger.info("SNS_TOPIC_ARN not set, skipping notification")
        return
    try:
        sns.publish(TopicArn=SNS_TOPIC_ARN, Subject=subject[:100], Message=message)
    except Exception:
        # The notification is this audit's only output: fail the invocation
        # so Lambda's retries and dead-letter queue see it.
        logger.exception("Failed to publish SNS notification")
        raise


def _fit(intro, entries, noun):
    """Joins (text, count) entries after `intro`, keeping the message under
    SNS's size limit: a publish over it is rejected and would lose the lot.
    What doesn't fit is replaced by a count; callers log every entry."""
    budget = SNS_MAX_MESSAGE_BYTES - len(intro.encode()) - 200  # 200: room for the note
    kept = []
    for i, (text, _) in enumerate(entries):
        budget -= len(text.encode()) + 1
        if budget < 0:
            dropped = sum(count for _, count in entries[i:])
            kept.append(
                f"\n[truncated: {dropped} more {noun} not shown; the full list is in this function's CloudWatch logs]"
            )
            break
        kept.append(text)
    return intro + "\n".join(kept)


def _principals_from_trust_policy(trust_policy):
    services = set()
    # "Statement" may be a single object rather than a list - both are valid IAM.
    for statement in _as_list(trust_policy.get("Statement")):
        if not isinstance(statement, dict):
            continue
        principal = statement.get("Principal", {})
        if not isinstance(principal, dict):
            continue
        svc = principal.get("Service")
        if svc is None:
            continue
        if isinstance(svc, str):
            services.add(svc)
        elif isinstance(svc, list):
            services.update(svc)
    return services


def _matching_ai_principals(trust_policy):
    services = _principals_from_trust_policy(trust_policy)
    return services.intersection(AI_SERVICE_PRINCIPALS)


def _as_list(value):
    if value is None:
        return []
    return value if isinstance(value, list) else [value]


def _unscoped_resource(service, resources):
    """Returns the first resource that covers every resource of a type in
    `service`, or None. Other services' ARNs in the same statement are
    ignored, so a wide log-group ARN doesn't flag a scoped secret."""
    # sts:AssumeRole resources are IAM role ARNs.
    arn_services = (service, "*", "iam") if service == "sts" else (service, "*")
    for resource in resources:
        if resource == "*":
            return resource
        parts = resource.split(":", 5) if isinstance(resource, str) else []
        if len(parts) != 6 or parts[2] not in arn_services:
            continue
        # S3 bucket ARNs (no account field) have no resource type: "bucket/*"
        # is one bucket's objects, not every resource of type "bucket". A
        # bucket segment of only "*" ("*/*") is objects in every bucket.
        typed = parts[2] != "s3" or parts[4]
        every_bucket = not typed and set(parts[5].partition("/")[0]) == {"*"}
        if parts[5] == "*" or every_bucket or (typed and TYPE_WIDE_RESOURCE.fullmatch(parts[5])):
            return resource
    return None


def _statement_is_risky(statement):
    if statement.get("Effect") != "Allow":
        return None

    actions = [a.lower() for a in _as_list(statement.get("Action"))]
    resources = _as_list(statement.get("Resource"))
    has_wildcard_resource = "*" in resources

    if "*" in actions:
        return "full wildcard action ('*')"

    # Allow + NotAction grants every action *except* the listed ones, which
    # on Resource "*" is effectively near-admin access.
    if statement.get("NotAction") is not None and has_wildcard_resource:
        return "Allow with NotAction on Resource '*' (grants everything except the listed actions)"

    for action in actions:
        service, _, rest = action.partition(":")
        if rest != "*" or service not in SENSITIVE_WILDCARD_SERVICES:
            continue
        if statement.get("NotResource") is not None:
            return f"service-wide wildcard action ({action}) with NotResource (every resource except the listed ones)"
        resource = _unscoped_resource(service, resources)
        if resource:
            return f"service-wide wildcard action ({action}) with Resource '{resource}'"

    not_actions = [a.lower() for a in _as_list(statement.get("NotAction"))]
    for sensitive in SENSITIVE_UNSCOPED_ACTIONS:
        # IAM action wildcards (* and ?) mean the same thing to fnmatch.
        # With NotAction, the action is granted unless a pattern excludes it.
        listed = any(fnmatchcase(sensitive.lower(), action) for action in not_actions or actions)
        if listed == bool(not_actions):
            continue
        if statement.get("NotResource") is not None:
            return f"{sensitive} allowed with NotResource (every resource except the listed ones)"
        resource = _unscoped_resource(sensitive.partition(":")[0].lower(), resources)
        if resource:
            return f"{sensitive} allowed on every resource of its type ({resource})"

    return None


def _evaluate_policy_document(doc, source_label, findings):
    # "Statement" may be a single object rather than a list - both are valid
    # IAM, and iterating a dict here would silently skip the whole policy.
    for statement in _as_list(doc.get("Statement")):
        if isinstance(statement, dict):
            reason = _statement_is_risky(statement)
            if reason:
                findings.append({"source": source_label, "sid": statement.get("Sid", "(no Sid)"), "reason": reason})


def _evaluate_role(role_name):
    findings = []

    try:
        paginator = iam.get_paginator("list_attached_role_policies")
        attached = [p for page in paginator.paginate(RoleName=role_name) for p in page.get("AttachedPolicies", [])]
    except READ_ERRORS:
        _record_gap("Failed to list attached policies for role %s", role_name)
        attached = []

    for policy in attached:
        if policy.get("PolicyArn", "").endswith(ADMIN_POLICY_ARN_SUFFIX):
            findings.append(
                {
                    "source": f"managed policy {policy['PolicyName']}",
                    "sid": "(whole policy)",
                    "reason": "AdministratorAccess attached",
                }
            )
            continue
        try:
            policy_arn = policy["PolicyArn"]
            version_id = iam.get_policy(PolicyArn=policy_arn)["Policy"]["DefaultVersionId"]
            doc = iam.get_policy_version(PolicyArn=policy_arn, VersionId=version_id)["PolicyVersion"]["Document"]
            _evaluate_policy_document(doc, f"managed policy {policy['PolicyName']}", findings)
        except READ_ERRORS:
            _record_gap("Failed to evaluate managed policy %s for role %s", policy.get("PolicyName"), role_name)

    try:
        paginator = iam.get_paginator("list_role_policies")
        inline_names = [n for page in paginator.paginate(RoleName=role_name) for n in page.get("PolicyNames", [])]
    except READ_ERRORS:
        _record_gap("Failed to list inline policies for role %s", role_name)
        inline_names = []

    for name in inline_names:
        try:
            doc = iam.get_role_policy(RoleName=role_name, PolicyName=name)["PolicyDocument"]
            _evaluate_policy_document(doc, f"inline policy {name}", findings)
        except READ_ERRORS:
            _record_gap("Failed to evaluate inline policy %s for role %s", name, role_name)

    return findings


def _iter_roles():
    try:
        paginator = iam.get_paginator("list_roles")
        for page in paginator.paginate():
            yield from page.get("Roles", [])
    except READ_ERRORS:
        _record_gap("Failed to list IAM roles; roles on this and later pages were not audited")


def _iter_bedrock_agents():
    try:
        paginator = bedrock_agent.get_paginator("list_agents")
        for page in paginator.paginate():
            yield from page.get("agentSummaries", [])
    except READ_ERRORS:
        _record_gap("Failed to list Bedrock Agents")


def _iter_action_group_lambda_arns(agent_id):
    """Yields (action_group_name, lambda_arn) for every action group on an
    agent's DRAFT version that's backed by a Lambda executor. Action
    groups can also use return-of-control (no Lambda) or the built-in
    code interpreter, which are skipped since there's no execution role
    to audit."""
    try:
        paginator = bedrock_agent.get_paginator("list_agent_action_groups")
        for page in paginator.paginate(agentId=agent_id, agentVersion="DRAFT"):
            for summary in page.get("actionGroupSummaries", []):
                action_group_id = summary["actionGroupId"]
                try:
                    detail = bedrock_agent.get_agent_action_group(
                        agentId=agent_id, agentVersion="DRAFT", actionGroupId=action_group_id
                    )["agentActionGroup"]
                except READ_ERRORS:
                    _record_gap("Failed to get action group %s for agent %s", action_group_id, agent_id)
                    continue
                executor = detail.get("actionGroupExecutor", {})
                lambda_arn = executor.get("lambda")
                if lambda_arn:
                    yield summary.get("actionGroupName", action_group_id), lambda_arn
    except READ_ERRORS:
        _record_gap("Failed to list action groups for agent %s", agent_id)


def _role_name_from_lambda_arn(lambda_arn):
    try:
        role_arn = lambda_client.get_function(FunctionName=lambda_arn)["Configuration"]["Role"]
    except READ_ERRORS:
        _record_gap("Failed to get function configuration for %s", lambda_arn)
        return None
    # arn:partition:iam::account:role/name (or role/path/name)
    return role_arn.rsplit("/", 1)[-1]


def _iter_bedrock_agent_action_group_roles():
    """Yields (role_name, context_label) for every Lambda execution role
    backing a Bedrock Agent action group. This is usually the
    higher-risk role of the two discovery paths, since it's what
    actually executes when the agent decides to act - and it's invisible
    to the trust-policy scan because its own trust policy names
    lambda.amazonaws.com, not Bedrock."""
    if not CHECK_BEDROCK_AGENT_ACTION_GROUPS:
        return
    for agent in _iter_bedrock_agents():
        agent_id = agent["agentId"]
        agent_name = agent.get("agentName", agent_id)
        for action_group_name, lambda_arn in _iter_action_group_lambda_arns(agent_id):
            role_name = _role_name_from_lambda_arn(lambda_arn)
            if role_name:
                yield role_name, f"Bedrock Agent '{agent_name}' action group '{action_group_name}' (via {lambda_arn})"


def lambda_handler(event, context):
    logger.info("Starting AI/agent IAM privilege audit")
    _gaps.clear()
    flagged_roles = []
    seen_role_names = set()

    for role in _iter_roles():
        role_name = role["RoleName"]
        trust_policy = role.get("AssumeRolePolicyDocument", {})
        matched_principals = _matching_ai_principals(trust_policy)
        if not matched_principals:
            continue

        findings = _evaluate_role(role_name)
        if findings:
            seen_role_names.add(role_name)
            flagged_roles.append(
                {
                    "role_name": role_name,
                    "role_arn": role.get("Arn"),
                    "context": f"Trusted by: {', '.join(sorted(matched_principals))}",
                    "findings": findings,
                }
            )

    for role_name, context in _iter_bedrock_agent_action_group_roles():
        if role_name in seen_role_names:
            continue  # already flagged via the trust-policy path
        findings = _evaluate_role(role_name)
        if findings:
            seen_role_names.add(role_name)
            try:
                role_arn = iam.get_role(RoleName=role_name)["Role"]["Arn"]
            except READ_ERRORS:
                role_arn = "(unknown)"
            flagged_roles.append(
                {
                    "role_name": role_name,
                    "role_arn": role_arn,
                    "context": context,
                    "findings": findings,
                }
            )

    if flagged_roles:
        entries = []
        for r in flagged_roles:
            lines = [f"\nRole: {r['role_name']} ({r['role_arn']})", f"  {r['context']}"]
            lines += [f"  - [{f['source']}] {f['sid']}: {f['reason']}" for f in r["findings"]]
            text = "\n".join(lines)
            # Logged per role, so the full findings survive a truncated or failed notification.
            logger.warning("Over-permissioned AI/agent role:%s", text)
            entries.append((text, len(r["findings"])))

        _notify(
            subject=f"AI agent IAM audit: {len(flagged_roles)} over-permissioned role(s) found",
            message=_fit(
                "The following IAM roles are trusted by an AI/agent service, or "
                "execute a Bedrock Agent action group, and carry broader "
                "permissions than typically necessary. Review and "
                "right-size these deliberately - this audit does not "
                "modify anything.\n",
                entries,
                "finding(s)",
            ),
        )
    else:
        logger.info("No over-permissioned AI/agent roles found")

    if _gaps:
        _notify(
            subject=f"AI agent IAM audit INCOMPLETE: {len(_gaps)} item(s) could not be read",
            message=_fit(
                "The audit could not read the items below, so roles or policies may have been "
                "skipped and a clean result is not proof of a clean account. Check the audit "
                "role's permissions and the Lambda logs.\n\n",
                [(f"- {g}", 1) for g in _gaps],
                "item(s)",
            ),
        )

    return {
        "statusCode": 200,
        "body": json.dumps(
            {
                "flagged_role_count": len(flagged_roles),
                "flagged_roles": [r["role_name"] for r in flagged_roles],
                "complete": not _gaps,
                "gaps": list(_gaps),
            }
        ),
    }
