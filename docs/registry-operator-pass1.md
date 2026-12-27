# Host-registry custody — Pass 1 (source candidate)

This is an **operator-only**, server-local extension of the existing
`host-deploy-gateway` administrative CLI. Run it on the existing Host-registry
Host over an already authorized administrative session (for example, the
existing approved SSM administrative channel **to Host-registry**, or an
already-authorized SSH login there). It is not an HTTP, GitHub webhook, SQS,
compiler RPC or arbitrary remote shell endpoint exposed to untrusted clients.
The OS operator must own the private gateway state directory. Do not grant
additional callers access to it merely because they can enroll a Host or
invoke compiler RPC. Confirm actual operator authorization during native
acceptance; this increment creates no new authentication service.

## Installation on the existing Host-registry Host (not performed here)

* Build and independently accept the exact source revision's Host-deploy wheel.
  Record the exact wheel SHA-256 and candidate source SHA; verify both before
  selection. Select it for the **Host-registry controller only**; do not repin, replace,
  stop, migrate, or otherwise modify the operating AWS compiler Host.
* Use the existing approved Host-registry installation procedure and runtime
  containing the gateway console script. If that runtime is replaced in-place,
  quiesce its existing dispatcher at an explicitly authorized safe boundary
  first (no outstanding affected dispatches); preserve its rollback wheel and
  full state. Use that runtime's interpreter to install the verified wheel with
  `python -m pip install --no-deps --force-reinstall /private/verified/host_deploy.whl`
  (substitute the exact actual wheel path)
  after checking compatibility with any existing gateway dependencies; verify
  `host-deploy-gateway --help` lists the registry operations. The existing
  service file uses `/usr/bin/host-deploy-gateway`, the environment file
  `/etc/host-deploy/gateway.env`, and
  `StateDirectory=host-deploy-gateway` with mode 0700. Keep these paths and
  permissions if that is the installed layout. If the installed executable
  differs, use its verified absolute path; do not change a working service's
  unit merely for these one-shot CLI operations.
* Preserve the complete existing gateway state, including
  `/var/lib/host-deploy-gateway/{ownership,workspaces,requests,adoptions}`.
  No new daemon, mandatory volume, database, network listener, queue, GitHub
  state store or command-sending service is required. The state directory
  must be a real durable server-owned private directory (not a client mount,
  symlink or temporary directory). Maintain private, externally fenced
  backups of the full directory; check capacity and the existing portable
  checkpoint 16 MiB bound before export. Do not silently prune command IDs.
* The existing authorized server-side AWS identity must resolve the same
  named profile (or null/default role) retained in each target workspace.
  Verify account, region, instance and `ManagedBy=host-deploy` /
  `ZogWorkspace` labels through the existing Cloud ownership check.
  The role needs the already-applicable STS identity, EC2 DescribeInstances,
  SSM SendCommand for AWS-RunShellScript on the selected instance, and
  GetCommandInvocation permissions. Use existing approved credentials/role
  configuration; do not copy credentials in checkpoints or broaden IAM to
  unrelated instances. Missing operator access or AWS authority is a native
  acceptance blocker, not justification to expose the compiler RPC.
* No service change on the target SSM Host is required. Existing direct
  `host-deploy --workspace …` commands for other workspaces continue to work.

## Transfer a particular existing workspace, with explicit writer exclusion

Select a **noncompiler test Host** for native acceptance. This procedure is
not authorization to move the current compiler. Identify the exact original
workspace and its already-recorded Host. A missing or incomplete workspace
does not authorize provisioning, guessing command identifiers, or invoking
the distinct missing-checkpoint adoption operation.

1. Inventory the source's `workspace.json`, `host.json`, launch/adoption
   lineage, job/reboot/lane records and every outstanding legacy runner
   `manifest.json` (stored beside its output, not originally inside the
   workspace). Record the workspace ID, account, region, instance ID,
   known SSM command IDs and job IDs. Keep the existing output/evidence
   files privately if needed for recovery.
2. Stop competing direct submissions for **this target** and explicitly fence
   all old writers, including copied workspaces and independently authorized
   AWS command senders. Ensure no client is actively writing the source
   workspace or legacy manifests. The workspace lock only excludes users of
   that same directory; the original retirement marker does not revoke AWS
   credentials, nor inhibit independent copies. Reconcile outstanding
   operations from their retained records; never rerun unknown submissions.
   The existing direct runner's manifests record known IDs, not every
   possible lost AWS response. Record any gap as uncertain and retain
   external provider evidence. Server-side gateway dispatch for this
   workspace and arbitrary direct mutations must also remain supervised
   and mutually excluded for the transfer.
3. In the old authorized environment (using the candidate Host-deploy CLI),
   export the existing state under the existing exclusive workspace lock:

   ```sh
   host-deploy checkpoint-export --workspace "$OLD_WORKSPACE" \
       --output "$PRIVATE_CHECKPOINT" --handoff \
       --run-manifest "$KNOWN_RUN_MANIFEST"
   sha256sum "$PRIVATE_CHECKPOINT"
   ```

   Repeat `--run-manifest` for each known legacy run; omit the option if
   none exist. Each manifest must bind the exact existing Host, run ID,
   known original/recovery SSM IDs and remote directory. The source becomes
   retired before publication. No replacement Host is created. If a reply
   is lost, preserve the retired source and retry export into a different
   private filename; do not clear the retirement marker or resume writing.
   Use exact archive identity for an already attempted gateway claim.
4. Transfer the private archive using the existing approved administrative
   channel to Host-registry, never GitHub. Bind and check the SHA-256 on
   arrival before claiming; do not transplant credentials or AWS profile
   secrets. Use a private staging directory with no competing writers.
   As the existing authorized operator on Host-registry:

   ```sh
   STATE=/var/lib/host-deploy-gateway
   host-deploy-gateway --state-directory "$STATE" claim-handoff "$PRIVATE_CHECKPOINT"
   host-deploy-gateway --state-directory "$STATE" registry-workspaces
   host-deploy-gateway --state-directory "$STATE" registry-status "$WORKSPACE_ID"
   host-deploy-gateway --state-directory "$STATE" registry-run-status "$WORKSPACE_ID" "$RUN_ID"
   ```

   The last command is only needed for a retained legacy run. Compare exact
   source/registry Host identity, workspace ID, job IDs and original/recovery
   SSM IDs; compare the private restored job/manifest records with the
   frozen source. Keep the original source retired until verified. A
   completed exact-archive claim can be re-read without rolling back a
   workspace that has subsequently gained new records. Restore preserves
   archived JSON bytes verbatim, so a claim interrupted after restore can
   resume against the original file hashes even for noncanonical JSON.
   Linux atomic no-replace directory publication eliminates the former empty
   destination reservation window. Hidden uncommitted restore staging is not
   a competing canonical workspace; the durable prepared claim instead
   retains its exact Host identity and excludes competing handoff/adoption.
   Retry the exact archive after interruption before or after publication
   under the same ownership lock. A published workspace marker is not
   completed custody until the retained ownership record reaches
   `owned`. While that record is `prepared`, registry listing omits the
   workspace and status/enable/command operations refuse without creating
   a workspace lock or changing the restored bytes; retry the exact archive.
   The ownership marker itself stages in a hidden sibling outside the restored
   tree and is atomically published without replacing another marker.
   A hard exit during marker staging likewise leaves the validated tree
   unchanged; marker publication is fsynced before final ownership.
   Do not remove
   hidden staging merely to retry. An independently existing destination,
   including an unproven empty directory left by obsolete code, is refused;
   retain it for explicitly fenced reconciliation rather than deleting it.
   Filesystems without atomic no-replace support are refused, not silently
   downgraded. Different checkpoint,
   competing Host claim or released ownership is refused. A previous
   **gateway's** entire request ledger is not a direct workspace checkpoint:
   preserve that gateway's full state under separate writer exclusion, not
   just a workspace zip. No cross-gateway live migration is attempted here.
5. After verifying custody and selecting the approved noncompiler target,
   run the one-time explicit selection:

   ```sh
   host-deploy-gateway --state-directory "$STATE" registry-enable "$WORKSPACE_ID"
   ```

   This verifies exact AWS ownership and binds the retained Host record to
   the current gateway custody. Selection is not carried as authority in a
   portable checkpoint. A future handoff needs fresh selection in the new
   custody; command records and legacy run records remain included. Legacy
   direct workspaces are not implicitly selected.

## Independent authorized clients

All examples below run **on Host-registry** through the existing operator
channel. The client needs only workspace ID and request ID, not a workspace
copy. Use a new canonical 32-lowercase-hex request ID for each intended
execution; reuse the *same* request ID, workspace, exact script bytes and
timeout for retries. Request identity is scoped to the selected workspace.
The submit operation reads UTF-8 script on stdin (24 KiB maximum, excluding
any NUL; timeout 1–86400 seconds). Do not put credentials, private keys or
other secrets in scripts; cloud provider invocation output and the private
ledger may retain script/output.

```sh
host-deploy-gateway --state-directory "$STATE" registry-status "$WORKSPACE_ID"
printf '%s\n' 'printf "%s\n" registry-test' |
    host-deploy-gateway --state-directory "$STATE" registry-command-submit \
        "$WORKSPACE_ID" "$REQUEST_ID" --seconds 120
host-deploy-gateway --state-directory "$STATE" registry-command-status "$WORKSPACE_ID" "$REQUEST_ID"
host-deploy-gateway --state-directory "$STATE" registry-command-observe "$WORKSPACE_ID" "$REQUEST_ID"
```

The initial response returns a submission phase and the exact returned SSM
CommandId (if known), not a declaration that the shell finished. Status reads
the central record with no AWS calls. Observe uses the existing
GetCommandInvocation method for that exact instance and command, retains
bounded provider status/response code/output, and never resubmits. A missing
or errored observation preserves the last known response. Protect the JSON
response and record from unauthorized disclosure; do not forward to GitHub.
The private intent record retains the exact script with its digest; routine
status lists the digest and timeout without repeating the script. Job names
are retained in registry-status; use the existing authenticated server-local
job command to inspect a previously submitted background job live:

```sh
host-deploy job-status --workspace "$STATE/workspaces/$WORKSPACE_ID" --job "$JOB_NAME"
```

This is the unchanged job-status path, which may issue its own read-only
remote SSM query and persists its observation in the central workspace.
For an explicitly migrated legacy runner command, observe a known ID
without starting/stopping the instance or invoking runner recovery:

```sh
host-deploy-gateway --state-directory "$STATE" registry-run-command-observe \
    "$WORKSPACE_ID" "$RUN_ID" "$COMMAND_ID"
```

Legacy runner recovery/collection remains the existing separately authorized
procedure for a stopped disposable instance; it is not automatically
triggered, and must not be applied to a running compiler.

The new command intent is durably written before the SSM call. The
existing single-attempt SSM mutation client and target ownership checks
are reused. The exclusive workspace lock serializes independent clients;
a busy caller retries with the same ID, not another ID. A changed intent
with the same ID is refused. A restart after entering `submitting`
without persisting the CommandId settles as `submission_uncertain`.
This may represent an accepted AWS request whose response was lost.
This is intentionally **not** exactly-once remote execution: SSM has no
transactional coupling to the local disk. Never blindly resubmit uncertain
intent; reconcile through authorized AWS evidence. Absence from AWS
observation is not proof of nonexecution. If the submitting client
disappears without remembering its ID, another operator lists retained
requests from registry-status rather than inventing a new request.

## Next SSH transport increment (not implemented)

The command transport seam is the pair `submit_command(script, seconds) ->
identifier` and `inspect_command(identifier) -> observation`, through the
selected server-owned transport factory. Pass 1 explicitly selects SSM only;
no fallback or SSH endpoint is created. The later SSH implementation must
bind each registered target identity to a separately authorized loopback-only
Host-registry listening port, an authorized target login key, and an exact
SSH host key. A persistent outbound reverse tunnel from each Qotom Host,
with supervised reconnect on LTE loss/reboot, is a separate provisioning
increment. The SSH adapter must durably bind target-side command/job
identity and execution state **before** acknowledging submission; a
disconnected SSH session cannot mean a command is safe to rerun. Remote
inspection must survive channel loss and registry process restart. Do not
substitute arbitrary TCP forwarding, disable host key verification, or
fallback to a different transport on uncertainty.

## Native acceptance boundary

The focused source tests use local temporary roots and a fake transport,
plus installed CLI and existing SSM adapter tests when boto3 is installed.
Native acceptance is separately authorized: verify the actual installed
controller entry point, existing operator channel and IAM, persistent
registry filesystem and exact noncompiler target identity; exercise
handoff, two independent clients, one benign command, observation following
client disappearance and registry process restart, and conflict refusal.
No AWS API, Host access, native install, service restart or compiler
migration is performed by the source assignment.
