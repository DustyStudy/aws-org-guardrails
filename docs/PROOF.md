# Live proof

The guardrails were deployed to real AWS organizations and probed with
real API calls: the baseline SCPs and the permissions boundary on
2026-09-29, the AI/ML SCPs, the newer baseline statements and the
`identity-center` module on [2026-10-06](#run-2-2026-10-06-aiml-scps-newer-statements-and-identity-center),
instance protection on 2026-11-12, and the baseline and AI/ML SCPs, the boundary
and `identity-center` in GovCloud on
[2026-12-07](#run-4-2026-12-07-govcloud), and Bedrock API keys and the Lambda
modules in GovCloud on
[2026-12-23](#run-5-2026-12-23-bedrock-api-keys-and-the-lambda-modules-in-govcloud).
This page records how, what happened, and what the runs did not cover.
Account IDs are replaced with `111122223333`.

## Run 1 (2026-09-29): baseline SCPs and the permissions boundary

### Setup

- **Target:** a new OU holding one otherwise empty member account, with the
  four SCP bundles attached next to FullAWSAccess (5 of 5 SCP slots).
- **Configuration:** the same settings planned for the organization-wide
  rollout: allowed regions `us-east-1`, `us-east-2`, `us-west-2`, and four
  exempt roles (`security-breakglass`, `security-pipeline`, the Prowler scan
  role and the StackSets execution role), each also covered by a protected
  prefix.
- **Code:** [`proof/main.tf`](../proof/main.tf) at v0.2.1. It creates the
  boundary and two test roles in the member account before attaching the
  SCPs, because afterwards nobody in the account can create a `security-*`
  role. The account is moved between OUs with the AWS CLI rather than
  Terraform, so a `terraform destroy` can never remove it from the
  organization.
- **Probes:** [`proof/probe.py`](../proof/probe.py), run as three principals
  in the member account:

  | Principal | Identity policy | Boundary | SCP exempt |
  |-----------|-----------------|----------|:---:|
  | `workload` | AdministratorAccess (the account's Identity Center admin session) | none | No |
  | `app-deployer` | AdministratorAccess | `workload-permissions-boundary` | No |
  | `breakglass` | AdministratorAccess | none | Yes |

Every probe is designed to change nothing when the guardrail works: EC2 calls
use DryRun, and other calls target resources that do not exist, so a request
that gets past the policies fails with NotFound instead of acting. The one
probe that needs a real resource (changing instance metadata options) runs
against a `t3.nano` launched with IMDSv2 for the purpose and terminated
afterwards.

AWS names the policy type in most AccessDenied messages ("with an explicit
deny in a service control policy"). EC2 returns an encoded message instead,
which `sts:DecodeAuthorizationMessage` turns into the matching statement.

### Results: 31 of 31 probes matched

| Principal | Request | Expected | Result | Detail | |
|---|---|---|---|---|---|
| workload | cloudtrail:StopLogging | scp | scp | AccessDeniedException: explicit deny in a service control policy | pass |
| breakglass | cloudtrail:StopLogging | not denied | not denied | TrailNotFoundException (reached the service; not denied by policy) | pass |
| workload | config:StopConfigurationRecorder | scp | scp | AccessDeniedException: explicit deny in a service control policy | pass |
| breakglass | config:StopConfigurationRecorder | not denied | not denied | NoSuchConfigurationRecorderException (reached the service; not denied by policy) | pass |
| workload | guardduty:DeleteDetector | scp | scp | AccessDeniedException: explicit deny in a service control policy | pass |
| workload | access-analyzer:DeleteAnalyzer | scp | scp | AccessDeniedException: explicit deny in a service control policy | pass |
| workload | iam:CreateAccessKey | scp | scp | AccessDenied: explicit deny in a service control policy | pass |
| breakglass | iam:CreateAccessKey | not denied | not denied | NoSuchEntity (reached the service; not denied by policy) | pass |
| workload | iam:CreateRole security-* (exempt-looking name) | scp | scp | AccessDenied: explicit deny in a service control policy | pass |
| workload | iam:UpdateAssumeRolePolicy on security-breakglass | scp | scp | AccessDenied: explicit deny in a service control policy | pass |
| workload | account:EnableRegion | scp | scp | AccessDeniedException: explicit deny in a service control policy | pass |
| workload | ec2:RunInstances without IMDSv2 | scp | scp | UnauthorizedOperation: explicit deny in a service control policy | pass |
| workload | ec2:RunInstances with IMDSv2 | not denied | not denied | DryRunOperation (would succeed) | pass |
| workload | ec2:DisableEbsEncryptionByDefault | scp | scp | UnauthorizedOperation: explicit deny in a service control policy | pass |
| breakglass | ec2:DisableEbsEncryptionByDefault | not denied | not denied | DryRunOperation (would succeed) | pass |
| workload | s3:PutAccountPublicAccessBlock | scp | scp | AccessDenied: explicit deny in a service control policy | pass |
| workload | ec2:DescribeInstances in us-east-1 | not denied | not denied | succeeded | pass |
| workload | ec2:DescribeInstances in us-east-2 | not denied | not denied | succeeded | pass |
| workload | ec2:DescribeInstances in eu-west-1 | scp | scp | UnauthorizedOperation: explicit deny in a service control policy | pass |
| workload | iam:ListRoles via eu-west-1 (global service) | not denied | not denied | succeeded | pass |
| breakglass | ec2:DescribeInstances in eu-west-1 | not denied | not denied | succeeded | pass |
| app-deployer | iam:CreateRole under /workload/ with the boundary | not denied | not denied | succeeded | pass |
| app-deployer | iam:CreateRole without the boundary | boundary | boundary | AccessDenied: denied by permissions boundary | pass |
| app-deployer | iam:CreateRole outside /workload/ | boundary | boundary | AccessDenied: denied by permissions boundary | pass |
| app-deployer | iam:DeleteRolePermissionsBoundary on itself | boundary | boundary | AccessDenied: denied by permissions boundary | pass |
| app-deployer | iam:CreatePolicyVersion on the boundary policy | boundary | boundary | AccessDenied: denied by permissions boundary | pass |
| app-deployer | organizations:DescribeOrganization | denied, type not named | denied, type not named | AccessDeniedException: You don't have permissions to access this resource. | pass |
| workload | organizations:DescribeOrganization | not denied | not denied | succeeded | pass |
| app-deployer | s3:ListAllMyBuckets | not denied | not denied | succeeded | pass |
| workload | ec2:ModifyInstanceMetadataOptions (IMDSv1 downgrade) | scp | scp | UnauthorizedOperation: explicit deny in a service control policy | pass |
| breakglass | ec2:ModifyInstanceMetadataOptions (IMDSv1 downgrade) | not denied | not denied | DryRunOperation (would succeed) | pass |

Organizations does not say which policy type denied a request. The paired
probes show the permissions boundary is the difference: the same call
succeeds for `workload` (no boundary) and is denied for `app-deployer` (same
AdministratorAccess identity policy, plus the boundary).

### What the live run caught

Two real defects were found on the way to this run. Neither showed up in the
unit tests, Access Analyzer or the policy simulator.

1. **Exempt role names could be claimed** (fixed in v0.2.0). Planning the
   rollout showed that the SCPs exempted roles by name but did not deny
   `iam:CreateRole` on those names, so any administrator in a member account
   could create `security-breakglass` and inherit its exemption. The probe
   `iam:CreateRole security-*` above confirms the fix live.
2. **The boundary could not be created** (fixed in v0.2.1). The first
   `terraform apply` failed with `MalformedPolicyDocument: The policy failed
   legacy parsing`. IAM does not accept a policy variable in the account field
   of a resource ARN, although Access Analyzer and the simulator both do. See
   [DESIGN.md](DESIGN.md#what-the-first-live-deployment-caught).

Two probes also had to be redesigned, which is worth knowing for anyone
writing similar tests: EC2 validates that an instance exists before it
checks authorization, and Organizations does not name the policy type in its
AccessDenied message.

## Run 2 (2026-10-06): AI/ML SCPs, newer statements and Identity Center

A second run covered what run 1 did not: the five `ai-ml-guardrails` SCPs,
the statements added to the baseline since run 1 (Amazon SES for IAM users
and external AWS RAM shares) and the `identity-center` module. By then the
baseline was attached at the organization root, so this run also shows the
proof working under an organization-wide rollout.

### Setup

- **Target:** an OU holding one member account. The OU carries the current
  `core` and `data-and-compute` bundles with `deny_ses_to_iam_users` on,
  plus the Bedrock logging and model allow-list SCPs. The account itself
  carries the two SageMaker SCPs and the Bedrock deny for IAM users. AWS
  allows five SCPs per target, so nine policies need two targets.
- **Exempt role:** `security-breakglass` is deployed from the management
  account with a service-managed StackSet. Nobody inside the account can
  create it once the baseline is attached, and the StackSets execution role
  is one of the exempt principals, which is how a real rollout creates it.
- **Identity Center:** one permission set with AdministratorAccess, an
  inline deny of one read-only action, and `workload-permissions-boundary`
  as a customer managed boundary, assigned to one user in the account.
- **Code:** [`proof/run2/main.tf`](../proof/run2/main.tf) and
  [`proof/run2/probe.py`](../proof/run2/probe.py).
- **Principals:** `workload` and `breakglass` as in run 1; `iam-user`, an IAM
  user the exempt role creates for the run, allowed `bedrock:*` and `ses:*`
  by its identity policy; and `sso`, a session signed in through the new
  permission set.

### Service control policies: 27 of 27 probes matched

| Principal | Request | Expected | Result | Detail | |
|---|---|---|---|---|---|
| workload | bedrock:DeleteModelInvocationLoggingConfiguration | scp | scp | AccessDeniedException: explicit deny in a service control policy | pass |
| workload | bedrock:DeleteGuardrail | scp | scp | AccessDeniedException: explicit deny in a service control policy | pass |
| breakglass | bedrock:DeleteGuardrail (the AI/ML SCPs have no exemptions) | scp | scp | AccessDeniedException: explicit deny in a service control policy | pass |
| workload | bedrock:ListGuardrails | not denied | not denied | succeeded | pass |
| workload | bedrock:InvokeModel, model off the allow-list | scp | scp | AccessDeniedException: explicit deny in a service control policy | pass |
| workload | bedrock:InvokeModel, allow-listed model | not denied | not denied | succeeded | pass |
| workload | bedrock:InvokeModel, inference profile of an allow-listed model | not denied | not denied | succeeded | pass |
| workload | bedrock:InvokeModel, inference profile of a model off the allow-list | scp | scp | AccessDeniedException: explicit deny in a service control policy | pass |
| workload | sagemaker:CreateNotebookInstance with direct internet access | scp | scp | AccessDeniedException: explicit deny in a service control policy | pass |
| workload | sagemaker:CreateNotebookInstance with root access | scp | scp | AccessDeniedException: explicit deny in a service control policy | pass |
| workload | sagemaker:CreateNotebookInstance without a subnet | scp | scp | AccessDeniedException: explicit deny in a service control policy | pass |
| workload | sagemaker:CreateNotebookInstance without a KMS key | scp | scp | AccessDeniedException: explicit deny in a service control policy | pass |
| workload | sagemaker:CreateNotebookInstance in a VPC, no internet, no root, with a KMS key (subnet does not exist) | not denied | not denied | succeeded | pass |
| workload | sagemaker:UpdateNotebookInstance to root access, on that notebook | scp | scp | AccessDeniedException: explicit deny in a service control policy | pass |
| workload | sagemaker:CreateTrainingJob without a volume KMS key | scp | scp | AccessDeniedException: explicit deny in a service control policy | pass |
| workload | sagemaker:CreateTrainingJob without an output KMS key | scp | scp | AccessDeniedException: explicit deny in a service control policy | pass |
| workload | sagemaker:CreateTrainingJob with both KMS keys | not denied | not denied | ResourceLimitExceeded (reached the service; not denied by policy) | pass |
| iam-user | bedrock:ListFoundationModels | scp | scp | AccessDeniedException: explicit deny in a service control policy | pass |
| iam-user | bedrock:InvokeModel, allow-listed model | scp | scp | AccessDeniedException: explicit deny in a service control policy | pass |
| iam-user | bedrock:ListGuardrails (not a model action) | not denied | not denied | succeeded | pass |
| workload | bedrock:ListFoundationModels | not denied | not denied | succeeded | pass |
| iam-user | ses:GetAccount | scp | scp | AccessDeniedException: explicit deny in a service control policy | pass |
| workload | ses:GetAccount | not denied | not denied | succeeded | pass |
| workload | ram:CreateResourceShare allowing external principals | scp | scp | AccessDeniedException: explicit deny in a service control policy | pass |
| workload | ram:CreateResourceShare, organization only | not denied | not denied | succeeded | pass |
| breakglass | ram:CreateResourceShare allowing external principals | not denied | not denied | succeeded | pass |
| workload | ram:AssociateResourceShare to the share that allows external principals | scp | scp | AccessDeniedException: explicit deny in a service control policy | pass |

27/27 probes matched their expectation.

`ResourceLimitExceeded` on the last training job is the account's instance
quota of zero, which SageMaker checks after authorization.

### Identity Center: 6 of 6 read-backs and 4 of 4 probes matched

The permission set was read back from Identity Center, and the role it
provisioned was read back from IAM in the member account:

| Read back | Expected | Result | |
|---|---|---|---|
| Session duration | PT1H | PT1H | pass |
| AWS managed policies | AdministratorAccess | AdministratorAccess | pass |
| Inline policy statement | ProofInlineDeny | ProofInlineDeny | pass |
| Permissions boundary on the permission set | workload-permissions-boundary | workload-permissions-boundary | pass |
| Account assignments | 1 USER | 1 USER | pass |
| Permissions boundary on the role provisioned in the account | arn:aws:iam::111122223333:policy/workload-permissions-boundary | arn:aws:iam::111122223333:policy/workload-permissions-boundary | pass |

| Principal | Request | Expected | Result | Detail | |
|---|---|---|---|---|---|
| sso | s3:ListAllMyBuckets | not denied | not denied | succeeded | pass |
| sso | iam:CreateRole without the boundary | boundary | boundary | AccessDenied: denied by permissions boundary | pass |
| sso | organizations:DescribeOrganization | denied, type not named | denied, type not named | AccessDeniedException: You don't have permissions to access this resource. | pass |
| sso | iam:GetAccountSummary | identity policy | identity policy | AccessDenied: explicit deny in an identity-based policy | pass |

4/4 probes matched their expectation.

The `sso` session has AdministratorAccess, so each denial comes from the
part of the permission set named in the result: the boundary, the inline
policy, or (for Organizations, which does not name it) the boundary again,
as in run 1.

### What this run established about probing these services

The modules needed no changes. Four of the probes did, and the reasons
matter to anyone testing SCPs on these services:

1. **SageMaker resolves the execution role and the KMS key before it checks
   authorization.** A request naming a role or key that does not exist
   fails validation and never reaches the SCP, so it looks allowed. The
   probes create a role with no permissions beyond `kms:DescribeKey` and a
   KMS key, and remove both afterwards.
2. **Some Bedrock models validate the request body before Bedrock checks
   authorization.** An empty body sent to a model off the allow-list
   returned `ValidationException`; a valid request to the same model was
   denied by the SCP. The probes send valid requests of a few tokens, so
   "not denied" means the model answered.
3. **Anthropic models need a use-case form before an account's first
   call**, which stops an allowed request for a reason unrelated to the
   SCP. The proof allow-list uses `amazon.titan*` and `amazon.nova-2-lite*`.
4. **`sagemaker:UpdateNotebookInstance` is only checked against a notebook
   that exists.** The one notebook request the guardrails allow names a
   subnet that does not exist, so it creates a notebook that fails to
   start. That notebook is used for the update probe and then deleted.

The run also confirms two points of design. The AI/ML SCPs exempt nobody:
the break-glass role is denied `bedrock:DeleteGuardrail` like everyone
else. And the model allow-list holds through inference profiles: a profile
of an allow-listed model works, and a profile of any other model is denied
on the underlying foundation-model ARN.

## Run 3 (2026-11-12): instance termination and stop protection

### Setup

The three `deny_instance_protection_changes` statements, rendered from this
branch, were attached on their own as a temporary SCP to an OU holding one
member account, which already sat under the organization-wide baseline.
One t3.nano (IMDSv2, hop limit 1) was launched there, probed with
`ModifyInstanceAttribute` DryRun calls as an Identity Center
`AdministratorAccess` session (not exempt), and then terminated; the SCP
was detached and deleted. Region us-east-1, commercial partition.

### Results: 4 of 4 probes matched

| Request | Expected | Result | Statements in the decoded denial |
|---|---|---|---|
| `DisableApiTermination={Value:true}` | denied | denied (explicit SCP deny) | `DenyInstanceDisableApiTerminationChange`, `DenyInstanceProtectionAttributeChange` |
| `Attribute=disableApiTermination`, `Value=true` | denied | denied (explicit SCP deny) | `DenyInstanceDisableApiTerminationChange`, `DenyInstanceProtectionAttributeChange` |
| `DisableApiStop={Value:true}` | denied | denied (explicit SCP deny) | `DenyInstanceDisableApiStopChange`, `DenyInstanceProtectionAttributeChange` |
| `SourceDestCheck={Value:true}` (control) | allowed | `DryRunOperation` | none |

The decoded authorization context showed EC2 sets both
`ec2:Attribute/<Name>` and `ec2:Attribute` for either request form, so
each protection change matches two of the three statements. Exempt roles
were not probed live; `tests/test_scps.py` covers them.

## Run 4 (2026-12-07): GovCloud

### Setup

- **Organization:** a GovCloud (US) test organization whose root already
  carries the four `scp-baseline` v0.5.0 bundles, applied by the
  organization's own pipeline. Its exempt principals are a deploy role and
  the Identity Center `AccountAdmin` role; its protected prefixes are
  `govcloud-org-`, `aws-reserved/sso.amazonaws.com/` and
  `OrganizationAccountAccessRole`.
- **Code:** [`proof/govcloud`](../proof/govcloud) on branch
  `fix/govcloud-live`. For one member account it adds the permissions
  boundary and the test principals, the `core` bundle (with the
  `deny_ses_to_iam_users` opt-in) and a `region-restriction` bundle that
  allows only `us-gov-west-1`, all seven AI/ML SCPs, and one Identity Center
  permission set with the boundary. That is 10 SCPs on the account, the
  GovCloud limit. All attachments are on the account, so no account moved
  between OUs and no existing SCP was detached.
- **Principals:** the `AccountAdmin` session is exempt in this organization,
  so it plays break-glass; the non-exempt `workload` principal is an assumed
  role with `AdministratorAccess` (it trusted the account during the run;
  the stack now limits it to the runner role). FIPS endpoints for the
  service calls (`AWS_USE_FIPS_ENDPOINT=true`); the probe now signs in to
  the Identity Center portal on its standard endpoint. Region
  `us-gov-west-1`.
- **Denied region:** with both GovCloud regions allowed, as at this
  organization's root, the region statement can never fire. Allowing only
  `us-gov-west-1` makes `us-gov-east-1` the denied region.

The first run matched 54 of 56 SCP probes. The two misses are explained
[below](#what-the-govcloud-run-established); the stack and the probe were
corrected and the second run matched everything.

### Baseline SCPs, region bundle and boundary: 29 of 29 probes matched

| Principal | Request | Expected | Result | Detail | |
|---|---|---|---|---|---|
| workload | cloudtrail:StopLogging | scp | scp | AccessDeniedException: explicit deny in a service control policy | pass |
| breakglass | cloudtrail:StopLogging | not denied | not denied | TrailNotFoundException (reached the service; not denied by policy) | pass |
| workload | config:StopConfigurationRecorder | scp | scp | AccessDeniedException: explicit deny in a service control policy | pass |
| breakglass | config:StopConfigurationRecorder | not denied | not denied | NoSuchConfigurationRecorderException (reached the service; not denied by policy) | pass |
| workload | guardduty:DeleteDetector | scp | scp | AccessDeniedException: explicit deny in a service control policy | pass |
| workload | access-analyzer:DeleteAnalyzer | scp | scp | AccessDeniedException: explicit deny in a service control policy | pass |
| workload | iam:CreateAccessKey | scp | scp | AccessDenied: explicit deny in a service control policy | pass |
| breakglass | iam:CreateAccessKey | not denied | not denied | NoSuchEntity (reached the service; not denied by policy) | pass |
| workload | iam:CreateRole govcloud-org-* (exempt-looking name) | scp | scp | AccessDenied: explicit deny in a service control policy | pass |
| workload | iam:UpdateAssumeRolePolicy on govcloud-org-guardrails-probe-protected | scp | scp | AccessDenied: explicit deny in a service control policy | pass |
| workload | ec2:RunInstances without IMDSv2 | scp | scp | UnauthorizedOperation: explicit deny in a service control policy | pass |
| workload | ec2:RunInstances with IMDSv2 | not denied | not denied | DryRunOperation (would succeed) | pass |
| workload | ec2:DisableEbsEncryptionByDefault | scp | scp | UnauthorizedOperation: explicit deny in a service control policy | pass |
| breakglass | ec2:DisableEbsEncryptionByDefault | not denied | not denied | DryRunOperation (would succeed) | pass |
| workload | s3:PutAccountPublicAccessBlock | scp | scp | AccessDenied: explicit deny in a service control policy | pass |
| workload | ec2:DescribeInstances in us-gov-west-1 | not denied | not denied | succeeded | pass |
| workload | ec2:DescribeInstances in us-gov-east-1 | scp | scp | UnauthorizedOperation: explicit deny in a service control policy | pass |
| workload | iam:ListRoles via us-gov-east-1 (global service) | not denied | not denied | succeeded | pass |
| breakglass | ec2:DescribeInstances in us-gov-east-1 | not denied | not denied | succeeded | pass |
| app-deployer | iam:CreateRole under /workload/ with the boundary | not denied | not denied | succeeded | pass |
| app-deployer | iam:CreateRole without the boundary | boundary | boundary | AccessDenied: denied by permissions boundary | pass |
| app-deployer | iam:CreateRole outside /workload/ | boundary | boundary | AccessDenied: denied by permissions boundary | pass |
| app-deployer | iam:DeleteRolePermissionsBoundary on itself | boundary | boundary | AccessDenied: denied by permissions boundary | pass |
| app-deployer | iam:CreatePolicyVersion on the boundary policy | boundary | boundary | AccessDenied: denied by permissions boundary | pass |
| app-deployer | organizations:DescribeOrganization | denied, type not named | denied, type not named | AccessDeniedException: You don't have permissions to access this resource. | pass |
| workload | organizations:DescribeOrganization | not denied | not denied | succeeded | pass |
| app-deployer | s3:ListAllMyBuckets | not denied | not denied | succeeded | pass |
| workload | ec2:ModifyInstanceMetadataOptions (IMDSv1 downgrade) | scp | scp | UnauthorizedOperation: explicit deny in a service control policy | pass |
| breakglass | ec2:ModifyInstanceMetadataOptions (IMDSv1 downgrade) | not denied | not denied | DryRunOperation (would succeed) | pass |

`account:EnableRegion` is not probed: the Account Management API has no
GovCloud endpoint.

### AI/ML SCPs: 28 of 28 probes matched

Five of the seven AI/ML SCPs are exercised below: logging and Guardrails,
the model allow-list, Bedrock for IAM users, notebook lockdown and
SageMaker encryption. The outside-org default bucket deny was attached but
not probed, and the global cross-region inference deny cannot fire in
GovCloud, which has no `global.*` profiles. The SES and RAM rows are
baseline statements.

The row "inference profile of a model off the allow-list" ran as
`workload`, which the one-region bundle denies on its own, so in this run
it does not isolate the allow-list (run 2 shows that in commercial AWS).
The probe now runs it as break-glass in GovCloud.

| Principal | Request | Expected | Result | Detail | |
|---|---|---|---|---|---|
| workload | bedrock:DeleteModelInvocationLoggingConfiguration | scp | scp | AccessDeniedException: explicit deny in a service control policy | pass |
| workload | bedrock:DeleteGuardrail | scp | scp | AccessDeniedException: explicit deny in a service control policy | pass |
| breakglass | bedrock:DeleteGuardrail (the AI/ML SCPs have no exemptions) | scp | scp | AccessDeniedException: explicit deny in a service control policy | pass |
| workload | bedrock:ListGuardrails | not denied | not denied | succeeded | pass |
| workload | bedrock:InvokeModel, model off the allow-list | scp | scp | AccessDeniedException: explicit deny in a service control policy | pass |
| workload | bedrock:InvokeModel, allow-listed model | not denied | not denied | AccessDeniedException: model access not enabled (passed the policies) | pass |
| breakglass | bedrock:InvokeModel, inference profile of an allow-listed model | not denied | not denied | AccessDeniedException: model access not enabled (passed the policies) | pass |
| workload | bedrock:InvokeModel, us-gov.* profile with only us-gov-west-1 allowed (region bundle) | scp | scp | AccessDeniedException: explicit deny in a service control policy | pass |
| workload | bedrock:InvokeModel, inference profile of a model off the allow-list | scp | scp | AccessDeniedException: explicit deny in a service control policy | pass |
| workload | sagemaker:CreateNotebookInstance with direct internet access | scp | scp | AccessDeniedException: explicit deny in a service control policy | pass |
| workload | sagemaker:CreateNotebookInstance with root access | scp | scp | AccessDeniedException: explicit deny in a service control policy | pass |
| workload | sagemaker:CreateNotebookInstance without a subnet | scp | scp | AccessDeniedException: explicit deny in a service control policy | pass |
| workload | sagemaker:CreateNotebookInstance without a KMS key | scp | scp | AccessDeniedException: explicit deny in a service control policy | pass |
| workload | sagemaker:CreateNotebookInstance in a VPC, no internet, no root, with a KMS key (subnet does not exist) | not denied | not denied | succeeded | pass |
| workload | sagemaker:UpdateNotebookInstance to root access, on that notebook | scp | scp | AccessDeniedException: explicit deny in a service control policy | pass |
| workload | sagemaker:CreateTrainingJob without a volume KMS key | scp | scp | AccessDeniedException: explicit deny in a service control policy | pass |
| workload | sagemaker:CreateTrainingJob without an output KMS key | scp | scp | AccessDeniedException: explicit deny in a service control policy | pass |
| workload | sagemaker:CreateTrainingJob with both KMS keys | not denied | not denied | ResourceLimitExceeded (reached the service; not denied by policy) | pass |
| iam-user | bedrock:ListFoundationModels | scp | scp | AccessDeniedException: explicit deny in a service control policy | pass |
| iam-user | bedrock:InvokeModel, allow-listed model | scp | scp | AccessDeniedException: explicit deny in a service control policy | pass |
| iam-user | bedrock:ListGuardrails (not a model action) | not denied | not denied | succeeded | pass |
| workload | bedrock:ListFoundationModels | not denied | not denied | succeeded | pass |
| iam-user | ses:GetAccount | scp | scp | AccessDeniedException: explicit deny in a service control policy | pass |
| workload | ses:GetAccount | not denied | not denied | succeeded | pass |
| workload | ram:CreateResourceShare allowing external principals | scp | scp | AccessDeniedException: explicit deny in a service control policy | pass |
| workload | ram:CreateResourceShare, organization only | not denied | not denied | succeeded | pass |
| breakglass | ram:CreateResourceShare allowing external principals | not denied | not denied | succeeded | pass |
| workload | ram:AssociateResourceShare to the share that allows external principals | scp | scp | AccessDeniedException: explicit deny in a service control policy | pass |

Bedrock model access was not enabled in the account, so the two allowed
model calls stopped at the missing model grant instead of completing.
Bedrock authorizes before it checks the grant: the off-list in-region
model had no grant either and returned the SCP deny, not the grant error.
A run with model access enabled would show the calls completing.

### Identity Center: 6 of 6 read-backs and 4 of 4 probes matched

| Read back | Expected | Result | |
|---|---|---|---|
| Session duration | PT1H | PT1H | pass |
| AWS managed policies | AdministratorAccess | AdministratorAccess | pass |
| Inline policy statement | ProofInlineDeny | ProofInlineDeny | pass |
| Permissions boundary on the permission set | workload-permissions-boundary | workload-permissions-boundary | pass |
| Account assignments | 1 USER | 1 USER | pass |
| Permissions boundary on the role provisioned in the account | arn:aws-us-gov:iam::111122223333:policy/workload-permissions-boundary | arn:aws-us-gov:iam::111122223333:policy/workload-permissions-boundary | pass |

| Principal | Request | Expected | Result | Detail | |
|---|---|---|---|---|---|
| sso | s3:ListAllMyBuckets | not denied | not denied | succeeded | pass |
| sso | iam:CreateRole without the boundary | boundary | boundary | AccessDenied: denied by permissions boundary | pass |
| sso | organizations:DescribeOrganization | denied, type not named | denied, type not named | AccessDeniedException: You don't have permissions to access this resource. | pass |
| sso | iam:GetAccountSummary | identity policy | identity policy | AccessDenied: explicit deny in an identity-based policy | pass |

### What the GovCloud run established

- **A one-region `region-restriction` denies `us-gov.*` cross-region
  inference.** A `us-gov.*` inference profile also routes to
  `us-gov-east-1`, and the SCP denies the request on
  `arn:aws-us-gov:bedrock:us-gov-east-1::foundation-model/...`. The first
  run expected the allow-listed profile to work for the workload and caught
  this. Allow both GovCloud regions or call in-region model IDs. The model
  allow-list itself lets the profile through: break-glass, which is exempt
  from the region bundle but not from the AI/ML SCPs, gets past every policy.
- **The second miss was the probe's, not the policy's:** `ses:GetAccount`
  for an IAM user is denied only with the `deny_ses_to_iam_users` opt-in,
  which the first apply did not attach. With it attached, it is denied.
- **`permission-boundary` could not be planned in `aws-us-gov`.** The first
  plan of this stack failed: the boundary kept the policies module's
  commercial default `allowed_regions`, which that module's own partition
  check rejects. Fixed on this branch, with a GovCloud test.
- **GovCloud limits:** 10 SCPs per root, OU or account and 10,240
  characters per SCP, read from Service Quotas, the same as commercial.
- **No GovCloud endpoint** for the Account Management API, AWS Budgets or
  Cost Explorer. `bedrock-cost-guardrails` now fails at plan time in
  `aws-us-gov`; deploy it in the paired commercial account.
- **IAM Access Analyzer `ValidatePolicy` in `aws-us-gov`:** 0 blocking
  findings on every default and all-options render, with the same three
  non-blocking findings as in commercial (two `REDUNDANT_RESOURCE`
  suggestions and the `aws:VpceOrgID` warning on the all-options
  `data-and-compute` bundle), and 0 findings on each of the seven standalone
  AI/ML SCP files.

## Run 5 (2026-12-23): Bedrock API keys and the Lambda modules, in GovCloud

Run on the code released as v0.7.0, before two later changes: the
`bedrock-mantle` model allow-list, and moving five IAM actions from the
boundary's broad Allow to a scoped one. Run in one GovCloud member account.
Every stack was destroyed afterwards.

### Detective and remediation modules: 19 of 19 checks passed

[`proof/modules`](../proof/modules/README.md) deploys `ai-agent-iam-auditor`,
`bedrock-logging-enforcement` and the event-driven notebook module in
`us-gov-west-1`, and the Config-rule notebook module in `us-gov-east-1`. Its
probe creates the conditions each module exists for and waits for the result.

| Module | Check | Result | Seen after |
|---|---|---|---|
| ai-agent-iam-auditor | Reports both over-permissioned roles, not the scoped one; no read gaps | pass | 0 min |
| ai-agent-iam-auditor | Scheduled run delivers the report over the encrypted topic | pass | 0 min |
| ai-agent-iam-auditor | DLQ alarm notifies the topic | pass | 3 min |
| bedrock-logging-enforcement | Bedrock can write to the SSE-KMS bucket | pass | 0 min |
| bedrock-logging-enforcement | Repairs logging after its text delivery is turned off | pass | 3 min |
| bedrock-logging-enforcement | Turns logging back on after it is deleted | pass | 7 min |
| bedrock-logging-enforcement | DLQ alarm notifies the topic | pass | 3 min |
| notebook-exposure/config-rule | Config rule marks the notebook NON_COMPLIANT | pass | 1 min |
| notebook-exposure/config-rule | Automatic remediation runs the Lambda through SSM Automation | pass | 1 min |
| notebook-exposure/config-rule | The notebook ends stopped, root off, still flagged | pass | 7 min |
| notebook-exposure/config-rule | DLQ alarm notifies the topic | pass | 3 min |
| notebook-exposure/event-driven | Running notebook with root access is stopped, and notified | pass | 5 min |
| notebook-exposure/event-driven | Its root access is disabled and the pending tag cleared | pass | 7 min |
| notebook-exposure/event-driven | The finished remediation is notified | pass | 7 min |
| notebook-exposure/event-driven | Notebook with direct internet access ends stopped, root off, still flagged | pass | 7 min |
| notebook-exposure/event-driven | Its recreation notice is delivered | pass | 7 min |
| notebook-exposure/event-driven | An invocation that fails every retry reaches the DLQ | pass | 4 min |
| notebook-exposure/event-driven | DLQ alarm notifies the topic | pass | 6 min |
| notebook-exposure/event-driven | Lambda error alarm notifies the topic | pass | 0 min |

"DLQ alarm" checks put a message on the queue directly, except the
event-driven module's, which is a real failed invocation. The Lambda error
alarm was exercised on that module only.

### SCPs: 29 of 29 and 36 of 36 probes matched

The SCPs under test exceed the 10 an account can have, so
[`proof/govcloud`](../proof/govcloud/README.md) now attaches them in two
phases. The baseline phase repeated the 29 probes of
[run 4](#baseline-scps-region-bundle-and-boundary-29-of-29-probes-matched)
with the same results. The AI/ML phase repeated run 4's probes and added
these:

| Principal | Request | Expected | Result | Detail | |
|---|---|---|---|---|---|
| workload | bedrock:PutModelInvocationLoggingConfiguration | scp | scp | AccessDeniedException: explicit deny in a service control policy | pass |
| workload | bedrock:InvokeModel, inference profile of an allow-listed model | not denied | not denied | AccessDeniedException: model access not enabled (passed the policies) | pass |
| iam-user | bedrock:InvokeAgent (agent does not exist) | scp | scp | AccessDeniedException: explicit deny in a service control policy | pass |
| iam-user | bedrock:CreateModelInvocationJob (buckets do not exist) | scp | scp | AccessDeniedException: explicit deny in a service control policy | pass |
| workload | iam:CreateServiceSpecificCredential (Bedrock API key) | scp | scp | AccessDenied: explicit deny in a service control policy | pass |
| iam-user | bedrock:ListGuardrails with a long-term API key | scp | scp | AccessDeniedException: explicit deny in a service control policy | pass |
| iam-user | bedrock-mantle:ListModels with a long-term API key | scp | scp | AccessDenied: explicit deny in a service control policy | pass |
| iam-user | bedrock:ListGuardrails with a short-term API key | scp | scp | AccessDeniedException: explicit deny in a service control policy | pass |
| workload | bedrock:ListGuardrails with a short-term API key | not denied | not denied | succeeded | pass |
| workload | bedrock-mantle:ListModels with a short-term API key | not denied | not denied | succeeded | pass |

The Identity Center half matched again: 6 of 6 read-backs and 4 of 4 probes.

### Root password recovery: denied in commercial AWS

To test `DenyRootUser`, the management account used centralized root access
to allow password recovery for a member account that has no root credentials.
AWS refused: `arn:aws:iam::111122223333:root is not authorized to perform:
iam:CreateLoginProfile ... with an explicit deny in a service control
policy`, naming the deployed `core` bundle. The error does not name the
statement. `DenyIamUserCredentials` covers that action, and `DenyRootUser`
leaves these sessions out, so with `deny_iam_user_credentials` on (the
default) nobody can give a member account's root user a password. The test
stopped there instead of loosening an organization-wide SCP.

### What this run established

- **`bedrock-mantle` needs its own deny.** It is a second Bedrock endpoint
  with its own IAM prefix, and the opt-in that keeps IAM users out of Bedrock
  did not cover it. Found while writing these probes, fixed, then probed.
- **The notebook state-change event arrives** in both GovCloud regions,
  although AWS's list of SageMaker events leaves it out. The stop-then-fix
  step depends on it.
- **The first baseline attempt matched 21 of 29.** The organization had since
  moved two bundles from its root to another OU, so they were not attached to
  this account. The stack now attaches every bundle it tests. The three
  denials for access keys and protected roles were credited to the root's
  v0.6.0 `core` bundle, not to the newer copy attached by this stack.
- **The missed S3 deny let the probe run.** It set the empty account's public
  access block to off, where it had been unset. The probe now writes the
  current setting back.
- **New accounts cannot create a Bedrock agent.** AWS closed Bedrock Agents
  Classic to them on 2026-07-30, so the auditor's action-group scan has no
  live proof.

## Not covered by these runs

- `organizations:LeaveOrganization`: not probed, because a guardrail bug
  would have acted on the real account. Covered by the offline tests.
- `DenyRootUser` against a signed-in root user. The commercial test account
  has no root credentials, and the baseline stopped the attempt to create
  them ([run 5](#root-password-recovery-denied-in-commercial-aws)). GovCloud
  has no root console sign-in. Covered by the offline tests.
- Bedrock API keys, `bedrock:InvokeAgent` and
  `bedrock:CreateModelInvocationJob` in commercial AWS: probed in GovCloud
  only (run 5).
- The outside-org SageMaker default bucket deny: attached, never probed.
- The model allow-list on the `bedrock-mantle` endpoint. It is opt-in
  (`allowed_bedrock_mantle_model_patterns`; without it the allow-list SCP
  does not cover that endpoint) and has offline tests only.
- Statements added in v0.7.0 that no row above names: offline tests only.
- `ram:UpdateResourceShare`, and `sagemaker:UpdateNotebookInstance` for
  anything but root access.
- Bedrock invocation logging was not configured in the account, so the
  denied delete had nothing to delete. The denial still came from the SCP.
- `identity-center`: customer managed policy attachments and group
  assignments. The run used an AWS managed policy and a user assignment.
- `bedrock-cost-guardrails` and `claude-apps-gateway`: not deployed. The
  detective and remediation modules in commercial AWS, and the auditor's
  scan of Bedrock agent action groups in either partition. See
  [PROOF-AI-ML.md](PROOF-AI-ML.md).
- GovCloud: a Bedrock model call that actually completes (model access was
  not enabled).

## Reproducing

```sh
aws organizations create-organizational-unit --parent-id <root> --name guardrails-sandbox
aws organizations move-account --account-id <sandbox> --source-parent-id <old-parent> --destination-parent-id <sandbox-ou>

cd proof
cp terraform.tfvars.example terraform.tfvars   # set profiles and the OU
terraform init && terraform apply

python probe.py --profile <sandbox-admin> --launch-instance   --breakglass-role "$(terraform output -raw breakglass_role_arn)"   --app-deployer-role "$(terraform output -raw app_deployer_role_arn)"   --boundary-policy "$(terraform output -raw boundary_policy_arn)"

terraform destroy   # then move the account back and delete the OU
```

Run 2 needs the baseline attached above the sandbox OU, an OU with only
FullAWSAccess attached directly, and a current `aws sso login` for the
assigned user:

```sh
cd proof/run2
cp terraform.tfvars.example terraform.tfvars   # set profiles, the OU, the Identity Center region and user
terraform init && terraform apply
terraform output -json > outputs.json

python probe.py --profile <sandbox-admin> --management-profile <management-admin> --outputs outputs.json

terraform destroy
```

The probe schedules its KMS key for deletion with a seven-day window, so
the key is billed for those days.
