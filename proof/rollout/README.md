# Rollout proof: a canary target and an expiring exception

**Status: not run yet.** Everything here has passed `terraform validate` and
the offline policy tests only. Nothing has been planned or applied against
AWS, and no result below is claimed until a run is recorded in
`docs/PROOF.md`.

## What it is meant to show

1. A guardrail (`deny_instance_protection_changes`, which is not on at the
   organization root) attached to a canary target only: one OU that holds
   one account, or that account. A control account outside the target is
   not affected.
2. An exception to it that is
   - limited to one role (`rollout-exception`) and one instance,
   - labelled with its owner, reason, ticket and expiry in the SCP's tags,
   - ended by AWS at `expires_at` through an `aws:CurrentTime` condition.
     Nobody edits, detaches or re-applies the SCP at expiry, and the probe
     prints the policy's content hash before and after to show it.

No account is moved between OUs, and nothing is attached to the root.

## How the SCP is built

`exception-scp/main.tf` renders nine Deny statements on
`ec2:ModifyInstanceAttribute`:

| Statements | Applies to | Where | When |
|---|---|---|---|
| 1-3, as `modules/policies` renders them | everyone but the organization's exempt roles and the exception role | every instance | always |
| 4-6, `...ExceptionOffTarget` | the exception role | every instance but the excepted one (`NotResource`) | always |
| 7-9, `...ExceptionExpired` | the exception role | every instance | from `expires_at` |

Every Sid starts with `RolloutProof`, so no other policy in the
organization shares one, the baseline bundles included. The probe accepts
a denial only when every matched statement is one of these Sids and of the
kind that case is about.

To see the JSON without AWS credentials, run the tests, which plan that
directory offline and evaluate the result:

```powershell
pytest -q tests/test_rollout_exception.py
```

## What you need

- Three AWS CLI profiles with administrator access: the management account,
  the canary account and a control account (a member account outside the
  canary target). The canary profile must not be one of the organization's
  exempt roles (`security-breakglass`, `security-pipeline`, `ProwlerScan`,
  `stacksets-exec-*`), or the first probe fails.
- A canary target with a free SCP slot.
- One subnet in us-east-1 in the canary account and one in the control
  account.
- An owner, a reason and a ticket for the exception, and an expiry at most
  4 hours ahead.

The stack creates one IAM role, three `t3.nano` instances (IMDSv2, hop
limit 1, no public IP, no key pair, a security group without rules,
encrypted root volume) and one SCP. The probe sends DryRun requests only.

## Steps (PowerShell)

Run from the repository root. Note the commit the statements are rendered
from:

```powershell
git rev-parse HEAD
```

### 1. Variables

```powershell
Copy-Item proof/rollout/terraform.tfvars.example proof/rollout/terraform.tfvars
# An expiry 90 minutes from now, for exception.expires_at:
(Get-Date).ToUniversalTime().AddMinutes(90).ToString("yyyy-MM-ddTHH:mm:ss'Z'")
```

Edit `proof/rollout/terraform.tfvars`. It is ignored by Git; keep real
account, OU and subnet IDs out of every committed file.

### 2. Confirm partition, account and region before any plan

```powershell
$management = "management-admin"; $canary = "canary-admin"; $control = "control-admin"
foreach ($p in $management, $canary, $control) {
  $id = aws sts get-caller-identity --profile $p --region us-east-1 | ConvertFrom-Json
  "{0}: partition={1} account={2} region=us-east-1" -f $p, $id.Arn.Split(':')[1], $id.Account
}
```

Stop if any line is not the account you expect. The providers pin the same
three account IDs with `allowed_account_ids`.

### 3. Plan, review, apply the saved plan

```powershell
terraform -chdir=proof/rollout init
terraform -chdir=proof/rollout plan -out rollout.tfplan
```

Review the plan: 9 resources to add, the attachment's `target_id` is the
canary target, nothing is changed or destroyed. The SCP content shows as
known after apply, because it names the excepted instance. Then:

```powershell
terraform -chdir=proof/rollout apply rollout.tfplan
```

The plan is refused if `expires_at` is in the past or more than 4 hours
ahead, or if the canary OU holds any account but the canary.

### 4. Probe before expiry

```powershell
$outputs = Join-Path $env:TEMP "rollout-outputs.json"
terraform -chdir=proof/rollout output -json | Out-File -Encoding utf8 $outputs
python proof/rollout/probe.py --phase before --outputs $outputs `
  --management-profile $management --canary-profile $canary --control-profile $control
```

The outputs file holds real IDs, which is why it goes to `$env:TEMP`. The
probe prints the three identities to stderr and a redacted Markdown report
to stdout. It exits 2 without probing if a profile is not the account in
the outputs, or if the SCP's targets are anything but the canary target.

Expected before expiry: the canary administrator is denied by the SCP; the
exception role is allowed on the excepted instance and denied by the SCP on
the other one; the `SourceDestCheck` control and the control account are
allowed.

### 5. Wait for expiry, change nothing, probe again

Do not run `terraform plan` or `apply` in between. The probe refuses
`--phase after` until one minute past `expires_at`.

```powershell
python proof/rollout/probe.py --phase after --outputs $outputs `
  --management-profile $management --canary-profile $canary --control-profile $control
```

Expected after expiry: the same, except that the exception role is now
denied by the SCP on the excepted instance too
(`...ExceptionExpired` statements), and the `SCP content sha256` line is
identical to the one from step 4.

### 6. Teardown through a saved destroy plan

```powershell
terraform -chdir=proof/rollout plan -destroy -out destroy.tfplan
terraform -chdir=proof/rollout apply destroy.tfplan
```

Review the destroy plan first: 9 resources to destroy, all of them created
in step 3. After expiry the destroy plan may warn that `expires_at` is in
the past; that check only guards new applies. If it stops the plan instead,
add `-refresh=false` to the `plan -destroy` command. The SCP is detached
before the canary instances are terminated, because terminating an instance
calls `ModifyInstanceAttribute`.

## Limits

- The tags record who owns the exception and why. AWS enforces the expiry
  and the scope; it does not enforce the tags.
- The canary administrator can assume the exception role, so before expiry
  the administrator can change protection on the one excepted instance. A
  real exception would trust a narrower principal.
- The AWS SCP syntax page documents `NotResource` in Deny statements.
- The offline evaluator and AWS agree only as far as the tests model the
  request. The live run is the evidence; this stack is how to get it.
