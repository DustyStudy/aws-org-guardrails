# Rolling out and owning the guardrails

How these guardrails moved into the pipeline that owns them, what a change goes through before it reaches every account, and one case where that process fell short.

Scope: one AWS organization of four accounts (management, security and two workload accounts), commercial partition, one owner. The pipeline repository is private. Commits below are its own unless a section links into this repository, so a reader cannot open them. Account, organization and policy IDs are removed. Times are UTC. "Recorded" means the step was written down when it was done and was not checked again for this page.

## Who owns what

| Part | Where it lives | Who can change it |
|---|---|---|
| SCP content | `aws-org-guardrails`, pinned by commit | A pull request here, then a pin change in the pipeline repository |
| Which SCPs are on, and where they attach | Pipeline repository, `organization` stack | The apply role, from a dispatched run on `main` |
| Terraform state for the three stacks | Versioned bucket in the security account | The apply role and one break-glass role. The bucket policy denies writes to anyone else |
| State for the bootstrap stack | Same bucket | The break-glass role only; the pipeline never touches it |
| Member-account roles the pipeline uses | StackSets in the scanner repository | The owner, by a hand-run apply; the `security-` prefix is SCP-protected inside the accounts. Since 2026-11-29 this includes the break-glass role |

All of these have the same owner, so nothing here shows separation of duties. No pull request in the pipeline repository has a review from a second person, and `main` has no branch protection. The repository is private on GitHub Free, where required reviewers on an environment are not available, so the approval step is a manual dispatch by the only collaborator.

## Moving the state (2026-11-26)

The SCPs, GuardDuty, Security Hub and the organization trail were managed from the scanner repository. They moved without being recreated.

1. The new repository described each existing resource and adopted it with `import` blocks.
2. Three GuardDuty resource types have no importer. The whole old state for that stack was copied into the empty new backend, with serial and lineage compared after the copy (recorded). The plan for that stack went from 43 to import and 108 to add (00:57) to 3 to add (01:16).
3. The old repository replaced the resources with `removed` blocks set to `destroy = false` (merged 01:48), then deleted the stacks (02:00).

It did not go cleanly:

| Dispatched apply | Result |
|---|---|
| 01:26, `6779728` | Failed. 15 imports completed, then registering a delegated administrator was refused because trusted access for that service was not on |
| 01:37, `6779728` | Failed. Two stacks applied, then `account-baseline` completed 12 imports and could not assume its role, because two member accounts did not have it |
| 01:44, `01cb284` | Succeeded, after the stack was switched to a role that existed. 4 added, 1 changed, 2 destroyed. The two destroys were the first half of replacing the default EBS key setting in two accounts |

The two failed applies left the organization partly migrated for about 18 minutes. The quick fix also had a cost: it put the break-glass admin role in the pipeline's hands. A later review recorded that as a finding, and by 2026-11-28 the pipeline used a least-privilege role and the break-glass role trusted only human administrator sessions.

The runbook said to turn applies on only after the old state was released. The switch was set at 01:26, before the old repository's change merged at 01:48.

## How a change reaches every account

1. A pull request runs a read-only plan. The plan roles cannot write state or locks and are denied reads of workload data.
2. A push to `main` plans again and keeps the saved plans for one day.
3. The owner dispatches an apply and names the plan run. The job rejects it unless it is a successful push run on `main` at the dispatched commit.
4. The job applies those saved plans without planning again. Terraform rejects a plan whose state has moved.

Of the 11 dispatches from 2026-11-26 to 2026-11-28, eight succeeded, two failed and one was cancelled.

Nothing that shipped went through a canary. Every SCP attaches at the organization root, so a change reaches all member accounts at once.

## Case: a guardrail with no ready way through it

On 2026-11-24 a live test of another module created a backup vault in a workload account, with Vault Lock and a policy that exempts the account administrator. It was to be torn down after its recovery point expired.

| When | What happened |
|---|---|
| 11-26 | The pull request turning on `deny_backup_destruction` ran its read-only checks. They found the vault and said "Deleting that vault after this applies needs an exempt role." They called it a leftover from a guardrail probe, which it was not |
| 11-28 16:47 | The change merged as `2807e21`. Its code comment says "Nothing uses AWS Backup today". No exemption was added, and nobody was named to clear the vault first |
| 11-28 16:50 | Applied at `9a99bc4`, a documentation commit on top: 3 SCPs changed at the root. The plan run ended 22 seconds before the apply was dispatched |
| 11-29 12:34 | Teardown as the account administrator. CloudTrail shows `DeleteBackupVaultLockConfiguration` and `DeleteBackupVaultAccessPolicy` denied by the SCP. Terraform reported the second one as destroyed |
| 11-29 12:43:43 | The owner detached the whole security-services SCP from the root in the management account's console, outside the pipeline |
| 11-29 12:44:14 | The lock was deleted, and the vault one second later |
| 11-29 12:44:38 | Reattached, 55 seconds after it was detached. At 13:58 it was the SCP's only target and its content matched the 11-28 apply exactly |

The guardrail worked. The process around it did not:

- **The warning had no owner.** The check found the conflict two days early. It was written in a pull request body, not in a task, and nobody was due to act on it.
- **The break-glass role was a name, not a role.** The SCP exempts a `security-breakglass` role. On 2026-11-29 that role did not exist in any member account. The exempt roles that did exist were a pipeline role without AWS Backup permissions, a read-only scanner and a StackSet execution role. The administrator's own break-glass role is not exempt. The management account could have created the missing role through a StackSet; that was not tried.
- **The narrow option was blocked.** The module takes a list of roles exempt from this one statement. The pipeline's own tests required that list to stay out of the configuration, so using it meant changing a test as well.
- **The fix was far wider than the need.** The need was one role, one vault and two API calls. Detaching the SCP removed all of its protections, including those for audit logging, GuardDuty and Access Analyzer, from every member account, for 55 seconds. The plan before it was clean, so the detachment was drift the pipeline did not know about.

Five days earlier the same wall had been met with a narrower change. A test trail could not be deleted, so the one administrator role was added to the exemption of one statement for 11 seconds (CloudTrail has both edits, with the delete just before the second), and the SCP was restored byte for byte (recorded). That was smaller, but it was still a hand edit: no expiry, and only a person remembering to undo it.

On 2026-11-29, after the teardown, the missing role was created in all three member accounts by a StackSet from the scanner repository (`489f17c`). In each account an assume without a source identity was denied and one with it worked, from the owner's management session. The owner can choose any source identity label. That this role can do what the SCP denies to others was not tested.

Later that day the pipeline added an alert on any attempt to assume the role from the management account. The first version (`d89a67c`) emailed allowed calls from two regions but missed a denied one, because CloudTrail records a denied call without the role ARN in its request. The next version (`2e1ccc0`) also matches the error message. In the retest two allowed calls and one denied call each produced an email. Only us-east-1 and us-west-2 were triggered, the denied match depends on AWS's error text, and a management administrator can turn the alert off.

## What an exception needs

From this case: one role, one resource, a stated reason, a named owner, and an end that does not depend on anyone remembering.

[`proof/rollout`](../proof/rollout) tried that live on 2026-11-29, commercial partition, us-east-1. The stack was applied from `dfe0a2f` and probed with `probe.py` at `eead93e`. The guardrail was `deny_instance_protection_changes`, which is not on at the root, because the root already denied backup deletion to everyone and no SCP below it could have allowed that again.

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

The first "before" run, at 14:14:26, scored 5 of 9. AWS had allowed and denied exactly the same requests, but the probe took the unnamed Allow statements in the decoded message for another policy. The decoded messages were read, the probe was changed to skip Allow statements only, and both runs above use that version.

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
