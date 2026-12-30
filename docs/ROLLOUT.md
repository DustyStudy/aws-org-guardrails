# Rolling out and owning the guardrails

How these guardrails moved into the pipeline that owns them, what a change goes through before it reaches every account, and how to plan an exception.

Scope: one AWS organization of four accounts (management, security and two workload accounts), commercial partition, one owner. The pipeline repository is private. Commits below are its own unless a section links into this repository, so a reader cannot open them. Account, organization and policy IDs are removed. Times are UTC. "Recorded" means the step was written down when it was done and was not checked again for this page.

## Who owns what

| Part | Where it lives | Who can change it |
|---|---|---|
| SCP content | `aws-org-guardrails`, pinned by commit | A pull request here, then a pin change in the pipeline repository |
| Which SCPs are on, and where they attach | Pipeline repository, `organization` stack | The apply role, from a dispatched run on `main` |
| Terraform state for the three stacks | Versioned bucket in the security account | The apply role and one break-glass role. The bucket policy denies writes to anyone else |
| State for the bootstrap stack | Same bucket | The break-glass role only; the pipeline never touches it |
| Member-account roles the pipeline uses | StackSets in the scanner repository | The owner, by a hand-run apply; the `security-` prefix is SCP-protected inside the accounts. This includes the break-glass role |

All of these have the same owner, so nothing here shows separation of duties. No pull request in the pipeline repository has a review from a second person, and `main` has no branch protection. The repository is private on GitHub Free, where required reviewers on an environment are not available, so the approval step is a manual dispatch by the only collaborator.

## Moving the state (2026-11-26)

The SCPs, GuardDuty, Security Hub and the organization trail were managed from the scanner repository. They moved without being recreated.

1. The new repository described each existing resource and adopted it with `import` blocks.
2. Three GuardDuty resource types have no importer. The whole old state for that stack was copied into the empty new backend, with serial and lineage compared after the copy (recorded). The plan for that stack went from 43 to import and 108 to add (00:57) to 3 to add (01:16).
3. The old repository replaced the resources with `removed` blocks set to `destroy = false` (merged 01:48), then deleted the stacks (02:00).

Before the first apply:

- Turn on trusted access for every service that gets a delegated administrator. Registration is refused without it.
- Create the role the pipeline assumes in every member account. Use a least-privilege role, and keep the break-glass role for human administrator sessions.
- Turn applies on only after the old state is released.

## How a change reaches every account

1. A pull request runs a read-only plan. The plan roles cannot write state or locks and are denied reads of workload data.
2. A push to `main` plans again and keeps the saved plans for one day.
3. The owner dispatches an apply and names the plan run. The job rejects it unless it is a successful push run on `main` at the dispatched commit.
4. The job applies those saved plans without planning again. Terraform rejects a plan whose state has moved.

Of the 11 dispatches from 2026-11-26 to 2026-11-28, eight succeeded, two failed and one was cancelled.

Nothing that shipped went through a canary. Every SCP attaches at the organization root, so a change reaches all member accounts at once.

A management account administrator can still edit or detach an SCP by hand, outside the pipeline, which the pipeline sees as drift. That was done twice in November 2026 to make a short exception: one statement's exemption was widened for 11 seconds, and one SCP was detached from the root for 55 seconds. Both were restored to the same content.

## Planning for an exception

An SCP at the root applies to every account administrator, so only an exempt role can change what it protects. Before turning on a deny:

- **Look for resources it would lock in.** For example, once `deny_backup_destruction` applies, only an exempt role can delete an existing backup vault, its lock or its access policy. Clear such resources first or add the exemption, and give that task an owner.
- **Create the exempt roles in every member account.** An exemption matches a role by name; the role still has to exist and have the permissions the work needs. Here a StackSet from the scanner repository creates the break-glass role in all three member accounts (`489f17c`). In each account an assume without a source identity was denied and one with it worked, from the owner's management session. The owner can choose any source identity label. That this role can do what the SCP denies to others was not tested.
- **Exempt one role from one statement.** The module takes a list of exempt roles for that. Detaching the SCP instead removes all of its protections from every member account.

The pipeline alerts on any attempt to assume the break-glass role from the management account (`2e1ccc0`). CloudTrail records a denied call without the role ARN in its request, so the alert also matches the error message. In a test, two allowed calls and one denied call each produced an email. Only us-east-1 and us-west-2 were triggered, the denied match depends on AWS's error text, and a management administrator can turn the alert off.

## What an exception needs

One role, one resource, a stated reason, a named owner, and an end that does not depend on anyone remembering.

[`proof/rollout`](../proof/rollout) shows that live, run on 2026-11-29, commercial partition, us-east-1. The stack was applied from `dfe0a2f` and probed with `probe.py` at `eead93e`. The guardrail was `deny_instance_protection_changes`, which is not on at the root: an SCP below the root cannot allow again what the root denies.

- **Canary:** the SCP was attached to one OU that already held one account. No account moved. The control account sat directly under the root.
- **Exception:** one role and one instance, with the owner, reason, reference and expiry in the SCP's tags. Three Deny statements limit the role to its instance and three more apply to it from 14:53:03, through `aws:CurrentTime`.
- **Probes:** nine `ec2:ModifyInstanceAttribute` DryRun requests before expiry (14:16:45) and the same nine after (14:58:01).

| Principal | Request | Before | After |
|---|---|---|---|
| Canary administrator | Change protection, excepted instance | Denied by the SCP | Denied by the SCP |
| Exception role | Change protection, excepted instance | Allowed | Denied by the expiry statements |
| Exception role | Change protection, other instance | Denied by the off-target statements | Denied by the off-target and expiry statements |
| Canary administrator | Change `SourceDestCheck` | Allowed | Allowed |
| Control administrator | Change protection | Allowed | Allowed |

All 18 matched, counting termination and stop protection separately. Each denial was decoded and counted only if the deny statements were the expected ones of this SCP. The SCP content hash was the same in both runs (`d51d091e...`).

The "before" results are from a rerun with the probe at `eead93e`, which skips the unnamed Allow statements in AWS's decoded denial message. The SCP was the same in both.

CloudTrail has one `CreatePolicy` and one `AttachPolicy` for this SCP at 14:14:17, one `DetachPolicy` and one `DeletePolicy` at 15:02:06, and no `UpdatePolicy` in the organization between 14:00 and 15:18. Nobody edited the SCP to end the exception. Read back at 15:18: the instances were terminated, the role, security groups and SCP were gone, and the root had the same six SCPs as before the run. Probe output as printed: [`proof/rollout/RESULTS.md`](../proof/rollout/RESULTS.md).

What it does not show:

- The owner named in the tags is also the person who wrote, approved and applied the exception. The tags are a record; AWS enforces the scope and the end, not the ownership.
- The canary administrator could assume the exception role. A real exception would trust a narrower principal.
- The run was a test of the mechanism. The guardrail was not promoted to the root, and the exception pattern is not in the production SCPs or the module.
- Expiry stops the role but does not remove the statements. Someone still has to clean them up.

## Not covered

- No production change has been rolled out through a canary.
- No second person has approved a change, and there is no on-call rotation to hand off to.
- Alerting on an SCP detached outside the pipeline is not shown here.
- Rolling back an SCP change through the pipeline has not been exercised.
- GovCloud.
