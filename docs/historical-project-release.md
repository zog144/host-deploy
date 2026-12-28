# Historical submitted Project release reconciliation

Source-only successor of accepted PR79
`628bd174c924be012e54f0d8aff11ef6d8b23967`. This is not a new
execution/admission path. It narrowly supports the historical PR64
source-less Fonts request with submitted schema-4 direct Project dispatch,
retained original pending receipt and completed prior protected pending
inspection, and an original Image-build-owned pipeline subsequently released.

At the producer revision used by the historical Project, Image-build
`PipelineMixin.release_pipeline()` sets the release flag first, releases
resources, writes every attempt's status as `{"status":"released"}`, then
publishes pipeline status `released`. Its remote operation result can remain
`pending`. PR79 recognizes existing terminal history but has no writer for
a newer historical readback, and its legacy Project-terminal branch is
success/failure-only. Do not set a pending result to completed or manufacture
a producer receipt. This correction records a distinct released outcome,
not successful compilation, failure, cancellation or new authority.

## Existing observation first, no command send

Use the accepted replacement controller wheel after independent acceptance,
under the existing sole-administrator/writer fence. The consumer and queue
submission remain stopped. Use the actual existing private state directory
and already authorized AWS read credentials in the frozen original account
and region. No current compiler lane selection, identity reinitialization,
retired grant, target runtime change, new AWS identity or command submission
is required. Existing read permissions for STS GetCallerIdentity, SSM
ListCommands (one exact command) and GetCommandInvocation (two exact
invocations) are required; do not broaden permissions automatically.
The implementation does not call SendCommand.

1. Run `historical-inspect "$REQUEST_ID"` and retain its evidence digest,
   the exact original request/CommandId and existing protected inspection
   journal. Confirm that the existing historical request matches this
   correction's narrow contract. Retain private backup of the entire gateway
   root, including prior retirement receipts.
2. Obtain the exact existing new read-only inspection's authenticated SSM
   result and its original script from the existing authorized Work evidence
   route. The precise operation, compiler account/region/instance, Project,
   source revision, pipeline and all attempts must match. The expected
   structured observation is documented below. A summary of statuses, a
   transport Success, or a script/output reconstructed from memory is **not**
   enough. If an already obtained command used a different exact read-only
   script which returns the specified complete observation, independent
   review of its actual command bytes and evidence is necessary; supply its
   exact SHA-256 with `--reviewed-script-sha256` and the review reference.
   This is a trust boundary: the administrator must attest that the reviewed
   script actually reads the authoritative records with the same custody and
   stable-snapshot guarantees. A SHA-256 alone does not prove that a script
   is read-only. No operator-supplied script or status is executed here.
3. If the existing observation is incomplete, do not transcode a summary or
   fill in missing fields. A read-only preparation is available:

   ```sh
   host-deploy-gateway --state-directory "$STATE" historical-project-prepare \
     "$REQUEST_ID" --evidence-sha256 "$ORIGINAL_EVIDENCE_SHA256"
   ```

   This only prints a fixed request-specific script and expected compiler
   target/digest. The script uses PR64's no-follow opened-directory custody
   reader, requires the exact original bound pipeline and rereads all source
   records to reject mixed evidence. It never imports the producer, contacts
   a controller, writes files, or performs a compile. Only if complete
   existing evidence is unavailable and separately authorized, Work can
   collect that exact script's read-only output using its **existing**
   authorized inspection channel. No Gateway send or new build execution.
   Keep the original pending inspection triplet and all previous results.
   If the provider no longer retains the original protected observation,
   this narrow reconciliation refuses; no fabricated earlier observation.
4. After review of the actual later readback (and confirmation of safe
   writer exclusion), use its distinct command ID and the unchanged
   original Gateway evidence digest:

   ```sh
   host-deploy-gateway --state-directory "$STATE" historical-project-reconcile \
     "$REQUEST_ID" --evidence-sha256 "$ORIGINAL_EVIDENCE_SHA256" \
     --inspection-command-id "$NEW_READ_ONLY_COMMAND_ID" \
     --review-reference "$REVIEW_REFERENCE" --confirm-release
   ```

   Add `--reviewed-script-sha256 "$EXACT_REVIEWED_SCRIPT_SHA256"` only for
   an independently accepted pre-existing read-only collector, as above.
   The administrative command verifies the authenticated provider account,
   target, exact original command and prior journal, the later command's
   actual script and authenticated successful invocation, the old
   protected readback's digest, and the new complete authoritative record
   projection. It compares every original known identity and the unchanged
   original request, operation binding and pending result digests. The
   pipeline must be released with release flag true and every original
   attempt durably released. A half-published release, changed source,
   different ownership, attempt, result, target or missing evidence fails.
   It does not use timestamps to infer ownership.
5. The receipt is published once under the existing dispatcher and request
   locks, in `historical-project-releases/<request-id>.json`, via the
   existing fsync-backed atomic save. It binds the exact original evidence
   digest and retains both authenticated inspection outputs, the later
   read-only command script hash, review and original CommandId.
   `state.json`, claim, pending observation, old inspection triplet,
   producer result and other original evidence are **not modified**.
   No `remote-result.json` is synthesized. The receipt is a local historical
   release disposition only. Interrupted publication may be retried using
   the exact same command, digest and review. Existing identical receipt
   is verified without AWS calls; different review, identity or changed
   original evidence refuses. Unpublished staging is not a receipt.
6. Repeat `historical-inspect`. A validated receipt exposes
   `project_reconciliation.outcome = "released"`,
   `producer_status = "pending"`, and `compilation_success = false`.
   Classification `completed` is historical retirement eligibility, not
   a changed Gateway execution state or successful compilation. The
   original Gateway completion remains running in the retained history.
   Separately confirm no outstanding execution, queue or external writer
   under the existing PR79 procedure. Only after the owner separately
   approves retirement, use the **new** inspection's evidence digest
   with `historical-retire --confirm-obsolete`. The new retirement
   receipt measures the original evidence and the reconciliation record.
   If anything is changed or removed, startup fails closed. Do not
   start the consumer merely because release reconciliation succeeded.
   Preserve PR79's protections and all historical retirement tombstones.

## Bounded observation contract

The earlier protected invocation must return the accepted PR64
`host-deploy-project-current-observation-v1` schema, including its
canonical evidence hash, exact original operation, selected Project owner,
pending status and original attempt IDs. The original protected report must
contain non-null canonical digests of its gateway request, producer request,
pipeline binding and complete pending producer result. All four must
match the later complete record digests; an absent earlier digest is
incomplete evidence, not evidence of preservation. The later existing invocation
must return one bounded JSON object, schema
`host-deploy-historical-project-release-observation-v1`. Its exact
structure is generated by the fixed reader:

- Selected Project root and owner UID, request and pipeline IDs, nonmutating
  and no-execution declarations.
- Exact original gateway request and producer request, producer pipeline
  binding, pipeline identity, owner contract/operation/repository/revision,
  exact targets and attempts map, release flag and status.
- Exact complete attempt status objects, and original still-pending
  producer result's identity/status/attempt list (not a fabricated
  terminal producer result).
- Canonical SHA-256 over each complete source JSON record, including full
  pipeline and result, each attempt status, and hash of the entire
  normalized observation excluding the hash itself. No raw policy, recipe
  inventory, credentials or error text is emitted.

The controller reads the provider's actual stdout, not caller-supplied
status or a hand-edited JSON file. Arbitrary historical command output
that lacks this evidence does not establish release. Existing read-only
Work evidence may be sufficient only if the exact authenticated output
and reviewed collector meet this contract. No native Host operations
were performed by the implementation or source regressions.
