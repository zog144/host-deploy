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
- `retired_outcome_unknown`: verified explicit missing-receipt retirement;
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
