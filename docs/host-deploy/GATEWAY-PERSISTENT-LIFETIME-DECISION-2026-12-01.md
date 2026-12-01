# Later persistent lifetime for an existing Gateway adoption (program #63)

This is a narrow successor to independently accepted PR67 `14fae462e`. It records an already effective, independently owner-authorized always-on policy; it does not convert a Host's lifetime, adopt another Host, create a launch checkpoint, change EC2 tags, disable/enable timers, write the remote marker, submit a job or edit adoption history. Work must verify actual current Gateway-owned host.json first. If the original adoption already recorded persistent, no decision is needed. If a previously unrecorded persistent projection already exists without a receipt, HOLD for attribution rather than fabricating provenance.

## Work procedure (only after independent source review and approved quiet window)

Use exact reviewed module and PR67's reviewed guard/probe in a compatible isolated administrative runtime; do not replace or restart the live Gateway worker with this branch. Quiesce the Gateway dispatcher and any competing owners/writers, preserve original adoption and Workspace evidence. Verify actual root/ancestors, lock custody, exact adopted Workspace, original completed adoption epoch, writer acknowledgements, original raw file SHA256 values and owner authorization reference. If the live policy is not already persistent (EC2 tag, protected marker, inactive expiry service, disabled/absent timer), HOLD. This command does not repair it.

Supply a protected operator decision JSON with exactly these fields (substitute actual observed values, never guessed):
schema=1, workspace_id, adoption_operation_id, ownership_epoch (same as adoption operation), instance_id, account_id, region, lifetime="persistent", adoption_record_sha256 (raw Gateway adoptions/<epoch>.json), adoption_sha256 (raw Workspace adoption.json), original_host_sha256 (raw original Workspace host.json), operator_authorization (bounded text referencing actual later owner decision).

Run using the reviewed administrative interpreter:
```
python -m zog.host_deploy.gateway.lifetime_decision --state-directory /var/lib/host-deploy-gateway status /protected/decision.json
python -m zog.host_deploy.gateway.lifetime_decision --state-directory /var/lib/host-deploy-gateway record /protected/decision.json
python -m zog.host_deploy.gateway.lifetime_decision --state-directory /var/lib/host-deploy-gateway status /protected/decision.json
```

Status checks local evidence only; locks may be opened. Record uses dispatcher, adoption and Workspace locks, validates original full adoption record/digest, local ownership/adoption, then reads the already-effective live EC2 policy and guarded fixed read-only SSM probe. Inspection has its own CommandId (not a build); lost inspection reply permits a new read-only inspection, no policy mutation. Durable receipt `persistent-lifetime-decision.json` in Workspace precedes projection of exactly one host field. Receipt binds original adoption/request/inventory, original host hash, owner reference, immutable identities, readback CommandId and probe digest, and exact projected host hash. No second receipt or conflicting authorization replaces it. On interrupted receipt-only state retry exact request after fresh live policy check; original adoption stays byte-identical. No manual edits. Prior jobs/reboots with different embedded host snapshots HOLD for separate compatibility review; no historical rewrite. Verify receipt and host projection hashes, original adoption/ownership unchanged, then run PR67's existing lineage and live lifetime preflight without submitting inputs. Checkpoint export retains receipt and denies incomplete projection. The original full Gateway adoption and ownership records remain on the original Gateway; exported receipt does not independently transfer Gateway authority. New remote acceptance remains separate, with distinct operation and writer window.

The receipt is consistency/audit evidence under trusted local operator custody, not a signature or independent proof of owner authorization. No claim of generic compiler adoption or changes to PR67's accepted job admission rule.
