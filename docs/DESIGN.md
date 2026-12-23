# Design notes

Why the modules are built the way they are, and what was traded away.

## Policies are rendered with `jsonencode`, not `aws_iam_policy_document`

`aws_iam_policy_document` is a data source, so it belongs to the AWS
provider. With a mocked provider in `terraform test` it returns placeholder
JSON, and outside tests it needs provider configuration just to build a
string. Writing the policies as HCL objects passed to `jsonencode` keeps the
`policies` module provider-free:

- `terraform plan` renders the real JSON offline, which the Python tests read.
- The other modules can be tested with a mocked provider and still assert on
  real policy content.
- `jsonencode` output is minified, which matters for the SCP size limit below.

The cost is losing the data source's statement merging and its validation of
element names. The evaluator raises on unknown statement elements, which
covers the second point.

## Four bundles, not one SCP per control

AWS allowed 5 SCPs attached directly to a root, OU or account, and each SCP
was limited to 5,120 characters. In May 2026 AWS raised both to 10 and
10,240. The bundles still keep to the old limits as a deliberate
compatibility choice, and `scp-baseline` defaults to 5 per target
(`max_scps_per_target` raises it to 10). FullAWSAccess normally takes one slot. One SCP
per control would hit the count limit almost immediately. One big SCP would
be hard to review and would eventually hit the size limit.

Four bundles grouped by what they protect leave a slot free.
`tests/test_scps.py` checks both limits on every render, and the
`scp-baseline` module refuses to plan an attachment that would exceed
`max_scps_per_target` once `other_scps_per_target` is counted.

## Exempt principals are required

Almost every Deny carries `ArnNotLike aws:PrincipalArn [exempt roles]`. The
modules refuse an empty list. Without an exemption, nobody could fix a broken
CloudTrail trail or roll GuardDuty settings forward without first detaching
the SCP from the whole OU, which is exactly the change window an attacker
would want.

The exemption matches roles by name, so the name itself has to be
protected. `DenyProtectedRoleChanges` denies `iam:CreateRole` as well as
every change to a protected role, and the `policies` module refuses an
exempt role whose name does not start with a protected prefix. Without both,
any administrator in a member account could create a role called
`security-breakglass` and inherit its exemption from every guardrail. This
gap was found while planning the first organization-wide rollout, before
any account ran with it. `test_nobody_can_create_a_role_named_like_an_exempt_principal`
now covers it.

Because exempt roles cannot be created inside a member account, create them
from the management account, for example with a service-managed StackSet
(its `stacksets-exec-*` role can be exempted and protected the same way).

Three statements have no exemption on purpose:

- `DenyLeaveOrganization`: no principal in a member account needs this.
- `DenyRootUser`: root in member accounts is handled from the management
  account (centralized root access), not from inside the account. Those
  `sts:AssumeRoot` sessions also use the root ARN, so the statement applies
  only when `aws:AssumedRoot` is absent. `DenyIamUserCredentials` still
  denies those sessions `iam:CreateLoginProfile`, so nobody can set a root
  password in a member account until that SCP is detached or the option is
  turned off.
- `RequireImdsV2OnLaunch`: it has no legitimate exception.

A test asserts that exactly these statements lack the exemption, so adding a
new statement without one fails CI until it is added to the list on purpose.

## The IMDSv2 rule is scoped to the instance resource

`ec2:RunInstances` is authorized once per resource it touches: the instance,
but also the AMI, subnet, security group, volume and network interface. Only
the instance request carries `ec2:MetadataHttpTokens`. With `Resource: "*"`,
`StringNotEquals` on a missing key evaluates to true and the deny would block
every launch. The mutation check below confirms the tests catch that.

A launch request with no metadata option is denied too, because
`StringNotEquals` is true when the key is missing. Callers must ask for IMDSv2
explicitly. Check how your launch tooling (launch templates, Auto Scaling,
Terraform) sets the option before attaching this bundle to a production OU.

## Region restriction uses `NotAction` with a global-service list

Global services (IAM, Organizations, STS, Route 53, CloudFront, Support,
billing) are served from one region. A region deny without a carve-out
breaks them for anyone whose SDK points elsewhere. The carve-out list is kept
short and reviewable. The tests assert both sides: `ec2:RunInstances` in
`eu-west-1` is denied, while `iam:CreateRole` and `sts:AssumeRole` from
`eu-west-1` are allowed.

Services pinned to us-east-1 are carved out too: ACM (CloudFront only takes
certificates from us-east-1), User Notifications and its contacts, ECR Public, and the
billing actions that replaced `aws-portal` (`billing`, `payments`, `tax`,
`invoicing`, `freetier`). Carving out ACM also allows certificates in other
regions, as AWS's own example does.

IAM Identity Center is regional. If its home region is not in
`allowed_regions`, add it, or administrators will be denied.

## CloudTrail and Config protections apply to every trail and recorder

The audit-logging statement uses `Resource: "*"`, so it also covers trails
that application teams create themselves. Scoping it to the organization
trail ARN would let teams manage their own trails. The trade-off chosen here
is that nothing but the security pipeline changes logging configuration. An
organization that wants team-owned trails should scope the CloudTrail
actions to the org trail ARN.

The statement protects the logging configuration, not the destination. The
organization trail's S3 bucket and its KMS key live in the log-archive
account, and their names are set outside this repository, so no SCP here
names them. Protect them where they live: a bucket policy that denies
deletes and policy changes outside the security pipeline, Object Lock, and
a key policy that keeps `kms:ScheduleKeyDeletion`, `kms:DisableKey` and
`kms:PutKeyPolicy` to the same roles.

## The boundary allows `*` and removes escalation paths

A permissions boundary is a ceiling, not a grant. `Allow *` in the boundary
grants nothing by itself: a principal still needs an identity policy. The
Deny statements close the known ways to climb out of the ceiling:

1. creating a role or user without the same boundary,
2. removing the boundary,
3. editing the boundary policy (new version or default version change),
4. changing (policies, trust, session duration, tags) or passing roles
   outside the delegated path,
5. touching Organizations or account settings.

These are the IAM escalation paths. The boundary does not close paths that
run through a service already acting as a more privileged role, because
none of them calls IAM or `iam:PassRole`:

- `lambda:UpdateFunctionCode` on an existing function whose execution role
  is an admin role,
- `ssm:SendCommand` or `ssm:StartSession` on an instance whose profile is
  an admin role,
- `codebuild:StartBuild` with `buildspecOverride` on a project whose
  service role is an admin role.

Denying those actions on `*` would break ordinary deployments of the
team's own functions, instances and projects, and the boundary cannot tell
which resource runs as which role. Keep privileged compute out of reach of
bounded principals (another account, or tags their identity policies
exclude) or deny those actions on it explicitly.

### What Access Analyzer caught

The first version used a plain `Allow * on *`. The Deny statements already
limited `iam:PassRole` to the delegated path, and the behavior tests passed.
IAM Access Analyzer still reported a SECURITY_WARNING
(`PASS_ROLE_WITH_STAR_IN_ACTION_AND_RESOURCE`) and a warning for
`iam:CreateServiceLinkedRole` on `*`, because it judges each Allow statement
on its own.

That is a fair objection, not a false positive: the safety of the boundary
depended on a separate Deny staying correct. The broad Allow now uses
`NotAction` to leave out `iam:PassRole` and `iam:CreateServiceLinkedRole`.
Two scoped Allow statements grant them back: PassRole only for roles under
the delegated path, and service-linked roles only for the services in
`service_linked_role_services`. The Deny on PassRole stays as a second layer.
Access Analyzer now reports 0 findings, and
`test_pass_role_is_not_granted_by_the_broad_allow` keeps it that way.

By 2026-12-23 AWS had added a check of the same kind
(`IAM_PERMISSIONS_MANAGEMENT_WITH_STAR_IN_RESOURCE`), which also flagged the
released v0.6.0 boundary. The five actions it names (attaching or putting a
role or user policy, and `iam:CreatePolicyVersion`) moved out of the broad
Allow in the same way, scoped to the delegated path. The Deny statements
already limited them to that path, so what a bounded principal can do is
unchanged. `test_policy_grants_are_scoped_without_the_deny_statements` keeps
it that way.

The trade-off is that a team adopting a service that needs a new
service-linked role must add it to the list (or have the platform team create
the role once).

### What the first live deployment caught

Access Analyzer, the IAM policy simulator and the behavior tests all
accepted a boundary whose resource ARNs used `${aws:PrincipalAccount}` for
the account (`arn:aws:iam::${aws:PrincipalAccount}:role/workload/*`). The
first real `CreatePolicy` call rejected it: `MalformedPolicyDocument: The
policy failed legacy parsing`. Creating each statement on its own showed the
rule: IAM does not accept a policy variable in the account field of a
resource ARN, while the same variable in a condition value is fine.

The resource ARNs now use `*` for the account. That matches the same
resources, because IAM API calls only ever act on the caller's own account.
The `iam:PermissionsBoundary` condition, which needs the exact ARN, keeps
`${aws:PrincipalAccount}`. The evaluator now raises on a policy variable in a
resource ARN's account field, so the tests fail the way IAM does.

The lesson: static validators are not the API. Only a real deployment proves
that a policy can be created.

The alternative, a boundary that lists allowed services, is stricter but has
to be updated every time a team adopts a new service. It also tends to grow
until it is effectively `*` anyway.

Checkov cannot see the rendered boundary (the JSON comes from a module
output), so no Checkov skips are needed or present. The behavior tests carry
that coverage instead.

## Identity Center: boundary required by default

The `identity-center` module refuses to plan a permission set with no
boundary unless its name is in `boundary_exempt_permission_sets`. The
exemption list makes a break-glass administrator possible and makes it
visible in code review. Sessions default to one hour and are capped at
twelve, the maximum Identity Center allows.

Account assignments depend on every policy and boundary attachment, so the
first sign-in with a new permission set never runs without them.

## How the tests were checked

A test suite that never fails proves little, so each of these deliberate
bugs was introduced into the policies and the suite was run against it:

| Mutation | Caught? |
|----------|:---:|
| Exemption condition changed from `ArnNotLike` to `ArnLike` | Yes |
| IMDSv2 rule widened from `instance/*` to `*` | Yes |
| `iam:*` removed from the global-service carve-out | Yes |
| Root-user ARN hard-coded to `arn:aws:` | Yes (GovCloud test) |
| Delegated path `NotResource` changed to `Resource` | Yes |
| `iam:CreateRole` removed from the protected-role statement | Yes |
| `StringNotEquals` changed to `StringNotLike` on the boundary check | No, and correctly so: without wildcards the two are equivalent |

## Roadmap

- **Resource control policies (RCPs):** a data-perimeter bundle (deny access
  from outside the organization to S3, KMS, STS and Secrets Manager).
- **Declarative policies for EC2:** enforce the IMDS default and block public
  AMI sharing at the service level rather than per API call.
- **Access Analyzer in CI:** run `scripts/validate_policies.py` from a
  read-only OIDC role on every pull request. It already caught one issue by
  hand (see above).
- **Live verification:** attach the bundles to a sandbox OU and record the
  results the way the remediation and evidence projects do.
