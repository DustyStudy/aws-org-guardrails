#!/usr/bin/env bash
# The fast checks that define done: the same gates two required CI jobs run.
#   bash scripts/check.sh            # everything below
#   bash scripts/check.sh terraform  # fmt -check, then init + validate per root  (Terraform fmt, validate and TFLint)
#   bash scripts/check.sh python     # ruff, pytest, policy JSON parses            (Policy behavior and Lambda tests (pytest))
# Needs on PATH: terraform (CI pins 1.16.4), and python3 3.12 with
# `pip install --require-hashes -r requirements-dev.txt` (ruff, pytest, boto3).
# `terraform init` downloads providers, so the registry must be reachable. Nothing here calls AWS.
# CI only: TFLint, `terraform test` on two Terraform versions (terraform test (Terraform ...)),
# and the scans in security-scan.yml, codeql.yml and scorecard.yml.
# Quiet on success; prints each failing check's output, then the list of failures, and exits 1.
set -uo pipefail
cd "$(dirname "$0")/.."

failed=()
run() { # name command...: run a check, keep its output only if it fails
  local name=$1 out
  shift
  if ! out=$("$@" 2>&1); then
    printf '== %s\n%s\n' "${name}" "${out}"
    failed+=("${name}")
  fi
}

validate() { # dir: init without a backend, then validate
  terraform -chdir="$1" init -backend=false -input=false -no-color && terraform -chdir="$1" validate -no-color
}

json_parses() {
  local f
  for f in policies/*/*.json; do
    python3 -m json.tool "${f}" >/dev/null || { echo "invalid JSON: ${f}"; return 1; }
  done
}

parts=("$@")
[ ${#parts[@]} -eq 0 ] && parts=(terraform python)
for part in "${parts[@]}"; do
  case "${part}" in
    terraform)
      run "terraform fmt" terraform fmt -check -recursive
      # A failed or empty find must fail the part, not skip every validate.
      if ! dirs=$(find modules examples tests/fixtures/render -name '*.tf' -printf '%h\n') || [ -z "${dirs}" ]; then
        printf '== terraform validate\nno Terraform roots found\n'
        failed+=("terraform validate: no roots")
      fi
      for dir in $(sort -u <<<"${dirs}"); do
        run "terraform validate ${dir}" validate "${dir}"
      done
      ;;
    python)
      run "ruff check" ruff check .
      run "ruff format" ruff format --check .
      run "pytest" python3 -m pytest -q
      run "policy JSON" json_parses
      ;;
    *)
      echo "unknown part: ${part} (use terraform or python)" >&2
      exit 2
      ;;
  esac
done

if [ ${#failed[@]} -gt 0 ]; then
  printf '\nChecks failed:\n'
  printf '  - %s\n' "${failed[@]}"
  exit 1
fi
