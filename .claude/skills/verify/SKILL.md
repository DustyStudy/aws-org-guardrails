---
name: verify
description: Check a change to the SCPs, permissions boundary or modules by rendering the real policy JSON offline and asking it which API calls it allows and denies, in both AWS partitions, then planning the changed module with a mocked provider. Use after changing anything under modules/, policies/, examples/ or guardrails_tools/, before opening a PR.
---

# Verify a change

Run the part that changed and show the real output and exit codes. Every statement needs both sides: a call it must deny, and a call it must leave alone (an exempt role, or an ordinary action). A deny that hits too much locks teams out of their accounts.

Run from the repo root, on Linux or in Git Bash, with Terraform and Python 3.12. Use `python3` where `python` is missing. Verifying never runs `terraform apply` or `destroy`, and never needs AWS credentials, so hide yours first:

```bash
unset AWS_PROFILE AWS_ACCESS_KEY_ID AWS_SECRET_ACCESS_KEY AWS_SESSION_TOKEN
export AWS_CONFIG_FILE=/dev/null AWS_SHARED_CREDENTIALS_FILE=/dev/null AWS_EC2_METADATA_DISABLED=true
export PYTHONDONTWRITEBYTECODE=1
```

## Baseline SCPs and boundary (`modules/policies/`)

`render()` runs Terraform on a fixture with no provider and returns the JSON that would be deployed. Ask about the action, role and condition keys your change is about.

```bash
ask() { python - "$@" <<'EOF'
import sys
from guardrails_tools.iam_eval import Request, scp_decision
from guardrails_tools.render import render
partition, region, role, action = sys.argv[1:]
context = {"aws:PrincipalArn": f"arn:{partition}:iam::111122223333:role/{role}", "aws:RequestedRegion": region}
print(scp_decision(render(partition).scps.values(), Request(action, "*", context)))
EOF
}
for p in "aws us-east-1" "aws-us-gov us-gov-west-1"; do
  ask $p workload/app s3:ListAllMyBuckets             # allow
  ask $p workload/app cloudtrail:StopLogging          # explicit_deny
  ask $p security-pipeline cloudtrail:StopLogging     # allow: exempt role
done
ask aws-us-gov us-east-1 workload/app ec2:RunInstances   # explicit_deny: region not allowed
```

Opt-in statements are off by default: pass `extra_vars={"<variable>": value}` to `render()`, and check that the call is allowed without it. For the boundary evaluate `render(partition).boundary` the way `tests/test_boundary.py` does. The evaluator raises on an IAM feature it does not model. Add the feature with its tests instead of working around it.

## Standalone policies (`policies/`)

```bash
json() { python - "$@" <<'EOF'
import json, sys
from guardrails_tools.iam_eval import Request, scp_decision
name, principal_type, action = sys.argv[1:]
with open(f"policies/ai-ml-guardrails/{name}.json") as f:
    print(scp_decision([json.load(f)], Request(action, "*", {"aws:PrincipalType": principal_type})))
EOF
}
json deny-bedrock-long-term-credentials AssumedRole bedrock:InvokeModel   # allow
json deny-bedrock-long-term-credentials User bedrock:InvokeModel          # explicit_deny
```

## Modules

Work in a copy, so `.terraform` and lock files stay out of the repo. Put the module you changed in `m`.

```bash
t=$(mktemp -d); cp -r modules policies "$t/"; m="$t/modules/scp-baseline"
terraform -chdir="$m" init -backend=false -input=false >/dev/null; echo "exit $?"   # exit 0
terraform -chdir="$m" validate -no-color; echo "exit $?"                            # exit 0
terraform -chdir="$m" test -no-color; echo "exit $?"                                # 0 failed, exit 0
```

"0 passed" also exits 0, so read the count. Then plan it with your own input, here in GovCloud:

```bash
rm "$m"/tests/*
cat > "$m/tests/mine.tftest.hcl" <<'EOF'
mock_provider "aws" {
  mock_data "aws_partition" {
    defaults = { partition = "aws-us-gov" }
  }
}
run "mine" {
  command = plan
  variables { target_ids = ["ou-ab12-cdefgh34"] }
}
EOF
mine() { terraform -chdir="$m" test -no-color -var "allowed_regions=[\"$1\"]" -var "exempt_principal_arns=[$2]"; echo "exit $?"; }
role='"arn:aws-us-gov:iam::*:role/security-breakglass"'
mine us-gov-west-1 "$role"   # accepted, exit 0
mine us-east-1 "$role"       # refused, "accepts only us-gov-* regions", exit 1
mine us-gov-west-1 ''        # refused, "needs at least one role", exit 1
```

Read a changed policy for a hardcoded partition. Hits in descriptions and error messages are examples, not ARNs in use:

```bash
grep -rn 'arn:aws:' modules policies --include='*.tf' --include='*.json' | grep -v 'description\|error_message\|e\.g\.'   # no output
```

## Lambdas (`modules/**/lambda/`)

Run the test file for the one you changed in `tests/lambdas/`, where every boto3 client is a mock, and add a case with your own input for each side. Never call a handler without those mocks. Install once, in a virtual environment, and skip it when present: `python -m pip install --require-hashes -r requirements-dev.txt`.

```bash
python -m pytest tests/lambdas -q -p no:cacheprovider; echo "exit $?"   # all passed, exit 0
```

## What this does not cover

- **What AWS does with an attached policy:** the manual proof runs in `proof/`, recorded in `docs/PROOF.md` and `docs/PROOF-AI-ML.md`. They attach real policies and are never part of verifying.
- **Policy grammar as AWS reads it:** `scripts/validate_policies.py` asks IAM Access Analyzer and needs credentials, so the maintainer runs it by hand.
- **Every module on the oldest and newest Terraform:** the `terraform test` jobs in `ci.yml`.

## Report

Finish with `bash scripts/check.sh` (several minutes, silent on success; it needs the dev requirements). Give the commands with their real output and exit codes, and name everything you did not run.
