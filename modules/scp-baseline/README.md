# scp-baseline

Creates the SCP bundles from the [`policies`](../policies) module and
attaches each enabled bundle to every target. Run it from the management
account or an account delegated for Organizations policy management.

The partition comes from the provider, so the same call works in GovCloud.
On 2026-12-07, IAM Access Analyzer ValidatePolicy in aws-us-gov returned 0
blocking findings on every rendered bundle; GovCloud has the same quotas as
commercial (10 SCPs per target, 10,240 characters per SCP).

In GovCloud, `aws-us-gov` has only `us-gov-west-1` and `us-gov-east-1`, so
`allowed_regions` with both makes the region-restriction bundle deny nothing.
List one region to restrict, or set `enable_region_restriction = false` to
free an SCP slot. With one region listed, IAM, Organizations, STS and the
other global services keep working in `us-gov-west-1`, where they sign.
One region also denies Bedrock `us-gov.*` cross-region inference profiles,
which route to both GovCloud regions (seen live on 2026-12-07: the deny is
on the `us-gov-east-1` foundation-model ARN). Use in-region model IDs, or
allow both regions, for accounts that call them.

## Inputs

| Name | Default | Description |
|------|---------|-------------|
| `target_ids` | (required) | Root, OU or account IDs to attach the bundles to. |
| `exempt_principal_arns` | (required) | Break-glass and security pipeline role ARN patterns. At least one. |
| `enabled_bundles` | all | Subset of `core`, `security-services`, `data-and-compute`, `region-restriction`. The plan fails on an empty set, an unknown name or a bundle that is turned off, so it never succeeds with fewer SCPs than asked for. |
| `other_scps_per_target` | `1` | SCPs already attached to each target (FullAWSAccess counts). The plan fails if the total would exceed `max_scps_per_target`. |
| `max_scp_characters` | `10240` | Largest bundle, in characters, the plan accepts (the current AWS limit, GovCloud included). Set `5120` in a partition that still has the old limit, so an oversized bundle fails at plan time. |
| `max_scps_per_target` | `5` | Per-target SCP limit the plan enforces: 5 (the pre-May 2026 quota, kept as a conservative default) or 10 (AWS's current quota, GovCloud included). |
| `allowed_regions` | `["us-east-1", "us-west-2"]` | Passed to `policies`. |
| `enable_region_restriction` | `true` | Passed to `policies`. |
| `deny_iam_user_credentials` | `true` | Passed to `policies`. |
| `deny_service_specific_credentials` | `false` | Passed to `policies`. |
| `require_imds_hop_limit_one` | `false` | Passed to `policies`. |
| `deny_athena_results_bucket_outside_org` | `false` | Passed to `policies`. |
| `deny_emr_log_bucket_outside_org` | `false` | Passed to `policies`. |
| `deny_instance_protection_changes` | `false` | Passed to `policies`. |
| `instance_protection_exempt_principal_arns` | `[]` | Passed to `policies`. |
| `deny_backup_destruction` | `false` | Passed to `policies`. |
| `backup_destruction_exempt_principal_arns` | `[]` | Passed to `policies`. |
| `deny_session_manager_preferences_changes` | `false` | Passed to `policies`. |
| `session_manager_preferences_exempt_principal_arns` | `[]` | Passed to `policies`. |
| `deny_tagged_kms_keys_off_org_network` | `false` | Passed to `policies`. |
| `deny_ses_to_iam_users` | `false` | Passed to `policies`. |
| `ses_iam_user_exempt_principal_arns` | `[]` | Passed to `policies`. |
| `third_party_vendor_networks` | `{}` | Passed to `policies`. |
| `deny_instance_credentials_outside_vpc` | `false` | Passed to `policies`. |
| `instance_credential_egress_cidrs` | `[]` | Passed to `policies`. |
| `protected_role_name_prefixes` | see `policies` | Passed to `policies`. |
| `name_prefix` | `"guardrails"` | SCP names are `<name_prefix>-<bundle>`. |
| `tags` | `{}` | Tags for every SCP. |

## Outputs

`policy_ids`, `policy_arns` (maps keyed by bundle) and `attachments`
(`bundle/target` keys).
