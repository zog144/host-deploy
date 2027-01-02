# Historical gateway request reconciliation (PR76 successor)

This is an administrative, local ledger operation, not a request migration,
new submission, cancellation, remote observation or authorization. It does not
touch operator commands, workspaces, SSM, SQS or remote jobs. The PR76 request
schema remains the only admission schema. The accepted PR64 (1ed57d4e23e1ff2d044b75e2eb3d98c016375386)
request validator accepted source-less build submissions, retired graphics
tasks and toolchain operations; those forms may be recognized for inspection
only, using the unchanged digest and transition-history rules.

## Preparation and dry run

Use the exact accepted successor installation on Host-registry. Obtain the
existing sole-operator fence, stop the gateway service and exclude *all* direct
gateway administrative writers (including dispatch/observe commands). Keep
queue submission disabled and independently check outstanding queue messages,
SSM command identities, producer pipelines and other execution evidence. Never
stop, cancel or resubmit a remote operation merely to clear a ledger entry.
Do not replace the protected runtime or alter workspace custody.

Set STATE to the actual existing service state directory. Run as the existing
authorized service administrator; no new account or privilege is required.

```sh
host-deploy-gateway --state-directory "$STATE" historical-inspect
host-deploy-gateway --state-directory "$STATE" historical-inspect "$REQUEST_ID"
```

These are read-only and do not create locks or directories. The output includes
the evidence manifest, its exact digest, the recognized request shape, validated
states (when available) and a classification:
- `obsolete_candidate`: validated durable history with no dispatch or
  completion and only basic local ledger evidence. It is not automatically
  obsolete; an owner must independently determine it is no longer wanted.
- `completed`: matching terminal dispatch evidence, or a generic terminal
  producer outcome. Present observations, claims, and protected Project
  readback/inspection evidence must agree with the original operation.
  Transport Success does not mean producer success. A pending observation
  requires later, matching terminal evidence; a pending Project cannot be
  resolved by reinterpreting an old SSM receipt. External confirmation of no
  outstanding activity is still required.
- `lock_only_candidate`: exactly one existing empty regular, single-link
  `request.lock`, with no request state, other local evidence or associated
  historical reservation/send intent. It is **not** a request. Independently
  confirm no outstanding activity or request before selecting its identity
  for exclusion. An empty directory or corrupt/missing state with other
  evidence is not eligible.
- `active`: prepared or nonterminal execution; refuse retirement.
- `uncertain`: unsupported history or insufficient/conflicting execution
  evidence; refuse retirement and return the diagnostic for further review.
- `obsolete`: exact verified ordinary retirement already published.
- `retired_outcome_unknown`: verified explicit missing-receipt retirement or
  verified supersession of a previous retirement;
  original running state and unknown remote outcome remain unchanged.

Unknown schema fields are counted, not printed; request arguments, remote
results, origin values and secrets are not emitted. Original evidence remains
available in the existing protected request directory for authorized inspection.
A schema mismatch is not itself evidence of obsolescence.

## Explicit retirement and recovery

For each independently reviewed obsolete candidate, completed request, or
proved lock-only non-request, record the specific owner decision (including the absence of outstanding
execution) in existing administrative records. Supply a nonsecret reference
to that decision and the exact dry-run evidence SHA-256:

```sh
host-deploy-gateway --state-directory "$STATE" historical-retire "$REQUEST_ID" \
  --evidence-sha256 "$EVIDENCE_SHA256" --review-reference "$REVIEW_REFERENCE" \
  --confirm-obsolete
```

This acquires the existing dispatcher and request locks. It rechecks the
reviewed evidence, then publishes one fsync-backed receipt in
`retired-requests/<request-id>.json`. Historical separate send-once intent, original CommandId and graphical
stage reservations associated with the request are also inspected and retained.
All original request and execution
evidence remains in `requests/<request-id>/`; only an empty coordination lock
may be created if absent. No original bytes or identifiers are rewritten. The
receipt is an exclusion and identity tombstone, not new execution authority.
For a lock-only non-request the receipt records disposition
`lock_only_non_request`, the exact identity-bound lock evidence digest, and the
prior classification `lock_only_candidate`. This requires the original lock
to exist; it does not create request state, move the lock or delete anything.
Every subsequent ordinary request access refuses the identity, including
duplicate deliveries. The receipt is checked against retained evidence before
startup reconciliation or supervised advancement can exclude the request.

If interrupted, keep the writer fence, repeat the exact same command, with the
same digest and review reference. Before atomic publication there is no
retirement; an abandoned private staging file has no authority. After
publication, exact retry returns the original receipt; competing decisions,
changed bytes, corrupt receipts and missing evidence are refused. Do not delete
receipts or move the evidence directory. Do not restart an older gateway binary
that does not enforce retirement receipts after any retirement is published.

Re-run historical-inspect; confirm every intended obsolete record is retired
and independently assess all remaining active entries before restarting the
existing service under the sole-operator fence. A non-retired incompatible
record blocks startup with its request ID. Do not use `reconcile` as a dry run:
it retains normal PR76 admission and dispatch-recovery semantics for active
requests. No queue, AWS, workspace or job changes are made by the two historical
commands. A genuinely uncertain or unsupported native record must be reviewed
with its retained evidence; it cannot be suppressed by a force option.

An already-submitted historical Project with unresolved producer status
remains a restart blocker unless the distinct, explicit missing-receipt
disposition below is independently authorized and verified. Neither an old CommandId, a successful earlier
inspection command, nor a review reference alone supplies terminal producer
evidence. No general administrative force-retire or automatic replay is provided.


## Submitted SSM dispatch retirement with unknown remote outcome

This distinct disposition is for a permanently abandoned submitted dispatch,
not for resolving a command which may still be running. It never changes the
original completion state to completed, failure, cancelled or released.
`InvocationDoesNotExist` alone is not sufficient: it can also occur before an
invocation becomes visible. Use the same exclusive authorized administrator
window above, with the consumer stopped, all direct writers excluded and queue
submission disabled. Independently confirm the exact bound AWS account, region,
instance and CommandId, that the invocation is unavailable (not access denied,
a network error or the wrong target), that the old target is stopped/terminated,
and that the identified pipeline was observed released. Retain the reviewed
private evidence at durable references. The operator explicitly accepts closing
this request permanently without establishing the command's remote outcome.
A still-operating target or unrelated/incomplete evidence is not eligible.

Read-only preparation:

```sh
host-deploy-gateway --state-directory "$STATE" historical-inspect "$REQUEST_ID"
host-deploy-gateway dispatch-retire-missing-receipt --help
```

Require active, accepted/admitted/submitted/running history, the original
recorded SSM CommandId and matching binding. Inspect retained dispatch under the
writer fence; no mutable dispatch-observe is needed. Use exact evidence SHA-256
from historical-inspect. This covers direct pipeline inspect/resume/cancel with
no retained result and the recognized PR64 submitted historical Fonts shape
with the original pending claim and exactly one bound prior protected inspection.
It refuses generic stages, unresolved additional inspection/send intents,
unrecognized records, terminal receipts, and existing reconciled/retired
requests (except exact idempotent retries of this decision). Do not discard a
prior pending observation or claim to make the operation eligible.

In a private new file prepare a bounded operator observation, using actual exact
values from the reviewed evidence (placeholders below must be replaced):

```json
{
  "schema": "host-deploy-ssm-receipt-unavailable-evidence-v1",
  "request_id": "REQUEST_ID",
  "command_id": "ORIGINAL_SSM_COMMAND_ID",
  "target": {
    "account_id": "BOUND_AWS_ACCOUNT",
    "region": "BOUND_AWS_REGION",
    "instance_id": "BOUND_COMPILER_INSTANCE"
  },
  "observed_at": "YYYY-MM-DDTHH:MM:SSZ",
  "ssm_status": "InvocationDoesNotExist",
  "ssm_reference": "private-review/missing-receipt",
  "target_state": "stopped",
  "target_reference": "private-review/target-state",
  "pipeline": {
    "pipeline_id": "BOUND_PIPELINE_ID",
    "status": "released",
    "released": true,
    "reference": "private-review/pipeline"
  }
}
```

The references must identify existing independently reviewed observations.
`observed_at` is the capture time of the reviewed evidence set, at or after
the original submission and the retained observation. Use UTC RFC3339; do not
invent evidence or dates. `target_state` may also be `terminated`. The
observation is an operator attestation, **not** an authenticated provider result;
the CLI validates its exact bytes and binding, does not contact AWS or certify
truth of the external observations. No credentials, stdout, stderr or secrets
belong in this file, reason or reference. Keep these in authorized custody.

Independently select the exact raw SHA-256 of the observation file and the
historical evidence digest. Under the same exclusive window:

```sh
host-deploy-gateway --state-directory "$STATE" dispatch-retire-missing-receipt "$REQUEST_ID" \
  --command-id "$ORIGINAL_SSM_COMMAND_ID" \
  --evidence-sha256 "$EVIDENCE_SHA256" \
  --observation-file "$OBSERVATION_FILE" --observation-sha256 "$OBSERVATION_SHA256" \
  --review-reference "$REVIEW_REFERENCE" \
  --reason "$NONSECRET_OPERATOR_REASON" --confirm-unknown-outcome
```

A successful command publishes one schema-2 retirement tombstone with disposition
`remote_outcome_unknown`, the original binding digest and CommandId, operator
UID, reason, review reference, original evidence digest, exact observation bytes
and digest. No execution evidence is replaced; the original `running` state
is intentionally retained. The receipt is revalidated before every startup
exclusion, and the existing request lock refuses the retired identity even on
duplicate delivery or explicit dispatch-submit. Historical inspection reports
`retired_outcome_unknown`; summary counts it in `retired_requests` and
`retired_unknown_outcome_requests`. Neither field represents successful
compilation or authoritative release. No other request is selected.

On interrupted publication, keep the writer fence, retry with exact same
arguments, evidence and operator account. A concurrent dispatcher refuses;
a competing decision or altered evidence refuses. Do not edit the original
record or tombstone, remove it to restore admission, replay the command, or
restart an older interpreter which cannot verify schema-2 receipts. Inspect the
exact result and all remaining requests before separately authorized service
restart. There is no change to SSM, SSH, Project, grants, or compiler files.

### Supersede a stale prior PR80 retirement after a missing invocation

Use this **only** for the historical submitted Fonts request contract with a
verified former schema-1 `completed/obsolete` marker, an unchanged retained
PR80 release-reconciliation receipt, and exactly one later replacement of
`dispatch-observation.json` with the original CommandId's
`{"status":"InvocationDoesNotExist"}` envelope. This is not general repair of
a corrupted ledger. It does not claim a terminal remote outcome or reuse the
prior release as proof of successful compilation.

Keep the service stopped, enforce exclusive custody of the canonical state,
and select the independently accepted interpreter that supports
`dispatch-supersede-retirement`. Do not run legacy writers, queue consumers,
dispatch-observe, submit, or reconciliation against this state during review.
Preserve the entire current state and original marker. Obtain the complete
ordered predecessor evidence array from authentic pre-retirement inspection
output. Save the array alone as JSON in a private file outside Gateway state.
Recompute its canonical digest using the same algorithm as historical-inspect
(sort keys, compact separators, ASCII JSON). Compare to the exact original
marker. Examine the complete current manifest under the writer fence. If it
cannot be obtained through ordinary historical-inspect because the stale marker
refuses, use the installed read-only snapshot (no AWS call):

```sh
python - "$STATE" "$REQUEST_ID" <<'PY'
import json, sys
from zog.host_deploy.gateway.historical import _snapshot
_, evidence, digest = _snapshot(sys.argv[1], sys.argv[2])
print(json.dumps({"evidence_sha256": digest, "evidence": evidence}, sort_keys=True))
PY
```

Use the already reviewed missing-invocation, stopped-target and released-pipeline
operator observation format above. In addition, independently verify the later
retained observation was recorded after the marker, and preserve its source
reference. The predecessor body might have been overwritten historically; do
not synthesize it. The full predecessor manifest must match its original
marker, and the unchanged PR80 release receipt must bind the predecessor base
manifest. The original normal release verifier still requires the original
observation; this operation verifies the preserved reports and triplet against
the digest-anchored predecessor and does not assert that missing body was read.

With the complete predecessor file, reviewed observation file and exact digests:

```sh
host-deploy-gateway --state-directory "$STATE" dispatch-supersede-retirement "$REQUEST_ID" \
  --command-id "$ORIGINAL_SSM_COMMAND_ID" \
  --predecessor-marker-sha256 "$ORIGINAL_MARKER_SHA256" \
  --predecessor-evidence-sha256 "$PREDECESSOR_EVIDENCE_SHA256" \
  --predecessor-manifest-file "$PREDECESSOR_MANIFEST_FILE" \
  --evidence-sha256 "$CURRENT_EVIDENCE_SHA256" \
  --observation-file "$OBSERVATION_FILE" --observation-sha256 "$OBSERVATION_SHA256" \
  --review-reference "$REVIEW_REFERENCE" --reason "$NONSECRET_OPERATOR_REASON" \
  --confirm-unknown-outcome --dry-run
```

Review the read-only response; schema 1 means the original marker still
verifies and no supersession is necessary. Schema 3 is the candidate
unknown-outcome supersession (the preview timestamp is not a persisted
decision). Any refusal is a HOLD, not authorization to edit the ledger.
After independent approval, under the same writer fence and operator identity,
repeat the exact command without `--dry-run`. It atomically publishes only
`retirement-supersessions/REQUEST_ID.json`, retaining the original marker in
`retired-requests`, both evidence digests, full predecessor manifest, bound
dispatch identity, verified operator inputs and decision. It never replaces
request/execution bytes or the prior release receipt. Existing valid markers are
unchanged. A repeat with identical inputs returns the persisted receipt; any
competing decision refuses. An interrupted write may be retried only with the
same inputs and fence; a staging file alone cannot permit startup.

Run `historical-inspect REQUEST_ID` and then all-request `historical-inspect`
using the same state directory. The selected request must be
`retired_outcome_unknown` while its original completion remains `running`;
the authenticated predecessor marker and exact current evidence must be
revalidated on startup. An orphan, altered receipt, marker or any changed
measured evidence refuses startup; both retirement identities fence replay,
including duplicate acceptance, dispatch submission and observation. The active
request set and summary must exclude the reconciled request, not the original
execution record. Inspect other requests independently. Restart only with
separate owner authorization and the exact accepted supporting interpreter;
never roll back to a legacy interpreter while the supersession is needed.
