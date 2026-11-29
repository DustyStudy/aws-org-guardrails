# Rollout proof: probe output, 2026-11-29

Stack applied from `dfe0a2f`. The probe replaces account IDs with `111122223333`. Context and limits: [docs/ROLLOUT.md](../../docs/ROLLOUT.md).

## Before expiry, first run, probe at `dfe0a2f` (5 of 9, a probe defect fixed in `eead93e`)

Phase: before. Exception expires_at 2026-11-29T14:53:03Z; probed at 2026-11-29T14:14:26Z.

SCP content sha256 `d51d091e53d69d9084f6015221b1e8e0f483fba90223426812caec7f3b3b9893`, 9 statements, attached to the canary target only.

| Principal | Instance | ModifyInstanceAttribute (DryRun) | Expected | Result | Detail | |
|---|---|---|---|---|---|---|
| canary-admin | excepted | DisableApiTermination={Value:true} | scp: guardrail | explicit deny outside the proof SCP | , RolloutProofDenyInstanceDisableApiTerminationChange, RolloutProofDenyInstanceProtectionAttributeChange | **FAIL** |
| canary-admin | excepted | DisableApiStop={Value:true} | scp: guardrail | explicit deny outside the proof SCP | , RolloutProofDenyInstanceDisableApiStopChange, RolloutProofDenyInstanceProtectionAttributeChange | **FAIL** |
| exception-role | excepted | DisableApiTermination={Value:true} | not denied | not denied | DryRunOperation (would succeed) | pass |
| exception-role | excepted | DisableApiStop={Value:true} | not denied | not denied | DryRunOperation (would succeed) | pass |
| exception-role | other | DisableApiTermination={Value:true} | scp: exception off target | explicit deny outside the proof SCP | , RolloutProofDenyInstanceDisableApiTerminationChangeExceptionOffTarget, RolloutProofDenyInstanceProtectionAttributeChangeExceptionOffTarget | **FAIL** |
| exception-role | other | DisableApiStop={Value:true} | scp: exception off target | explicit deny outside the proof SCP | , RolloutProofDenyInstanceDisableApiStopChangeExceptionOffTarget, RolloutProofDenyInstanceProtectionAttributeChangeExceptionOffTarget | **FAIL** |
| canary-admin | excepted | SourceDestCheck={Value:true} | not denied | not denied | DryRunOperation (would succeed) | pass |
| control-admin | control | DisableApiTermination={Value:true} | not denied | not denied | DryRunOperation (would succeed) | pass |
| control-admin | control | DisableApiStop={Value:true} | not denied | not denied | DryRunOperation (would succeed) | pass |

5/9 probes matched their expectation.

## Before expiry, probe at `eead93e`

Phase: before. Exception expires_at 2026-11-29T14:53:03Z; probed at 2026-11-29T14:16:45Z.

SCP content sha256 `d51d091e53d69d9084f6015221b1e8e0f483fba90223426812caec7f3b3b9893`, 9 statements, attached to the canary target only.

| Principal | Instance | ModifyInstanceAttribute (DryRun) | Expected | Result | Detail | |
|---|---|---|---|---|---|---|
| canary-admin | excepted | DisableApiTermination={Value:true} | scp: guardrail | scp: guardrail | RolloutProofDenyInstanceDisableApiTerminationChange, RolloutProofDenyInstanceProtectionAttributeChange | pass |
| canary-admin | excepted | DisableApiStop={Value:true} | scp: guardrail | scp: guardrail | RolloutProofDenyInstanceDisableApiStopChange, RolloutProofDenyInstanceProtectionAttributeChange | pass |
| exception-role | excepted | DisableApiTermination={Value:true} | not denied | not denied | DryRunOperation (would succeed) | pass |
| exception-role | excepted | DisableApiStop={Value:true} | not denied | not denied | DryRunOperation (would succeed) | pass |
| exception-role | other | DisableApiTermination={Value:true} | scp: exception off target | scp: exception off target | RolloutProofDenyInstanceDisableApiTerminationChangeExceptionOffTarget, RolloutProofDenyInstanceProtectionAttributeChangeExceptionOffTarget | pass |
| exception-role | other | DisableApiStop={Value:true} | scp: exception off target | scp: exception off target | RolloutProofDenyInstanceDisableApiStopChangeExceptionOffTarget, RolloutProofDenyInstanceProtectionAttributeChangeExceptionOffTarget | pass |
| canary-admin | excepted | SourceDestCheck={Value:true} | not denied | not denied | DryRunOperation (would succeed) | pass |
| control-admin | control | DisableApiTermination={Value:true} | not denied | not denied | DryRunOperation (would succeed) | pass |
| control-admin | control | DisableApiStop={Value:true} | not denied | not denied | DryRunOperation (would succeed) | pass |

9/9 probes matched their expectation.

## After expiry, probe at `eead93e`

Phase: after. Exception expires_at 2026-11-29T14:53:03Z; probed at 2026-11-29T14:58:01Z.

SCP content sha256 `d51d091e53d69d9084f6015221b1e8e0f483fba90223426812caec7f3b3b9893`, 9 statements, attached to the canary target only.

| Principal | Instance | ModifyInstanceAttribute (DryRun) | Expected | Result | Detail | |
|---|---|---|---|---|---|---|
| canary-admin | excepted | DisableApiTermination={Value:true} | scp: guardrail | scp: guardrail | RolloutProofDenyInstanceDisableApiTerminationChange, RolloutProofDenyInstanceProtectionAttributeChange | pass |
| canary-admin | excepted | DisableApiStop={Value:true} | scp: guardrail | scp: guardrail | RolloutProofDenyInstanceDisableApiStopChange, RolloutProofDenyInstanceProtectionAttributeChange | pass |
| exception-role | excepted | DisableApiTermination={Value:true} | scp: exception expired | scp: exception expired | RolloutProofDenyInstanceDisableApiTerminationChangeExceptionExpired, RolloutProofDenyInstanceProtectionAttributeChangeExceptionExpired | pass |
| exception-role | excepted | DisableApiStop={Value:true} | scp: exception expired | scp: exception expired | RolloutProofDenyInstanceDisableApiStopChangeExceptionExpired, RolloutProofDenyInstanceProtectionAttributeChangeExceptionExpired | pass |
| exception-role | other | DisableApiTermination={Value:true} | scp: exception off target | scp: exception off target | RolloutProofDenyInstanceDisableApiTerminationChangeExceptionExpired, RolloutProofDenyInstanceDisableApiTerminationChangeExceptionOffTarget, RolloutProofDenyInstanceProtectionAttributeChangeExceptionExpired, RolloutProofDenyInstanceProtectionAttributeChangeExceptionOffTarget | pass |
| exception-role | other | DisableApiStop={Value:true} | scp: exception off target | scp: exception off target | RolloutProofDenyInstanceDisableApiStopChangeExceptionExpired, RolloutProofDenyInstanceDisableApiStopChangeExceptionOffTarget, RolloutProofDenyInstanceProtectionAttributeChangeExceptionExpired, RolloutProofDenyInstanceProtectionAttributeChangeExceptionOffTarget | pass |
| canary-admin | excepted | SourceDestCheck={Value:true} | not denied | not denied | DryRunOperation (would succeed) | pass |
| control-admin | control | DisableApiTermination={Value:true} | not denied | not denied | DryRunOperation (would succeed) | pass |
| control-admin | control | DisableApiStop={Value:true} | not denied | not denied | DryRunOperation (would succeed) | pass |

9/9 probes matched their expectation.
