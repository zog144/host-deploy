# Integrated SSH transport and historical gateway reconciliation

This successor combines the independently accepted PR76 base
`eb8ebe9855601a19dc07277976ad8564e1757f9f`, PR77 SSH
`c849b609978cf816bc8877ca6e4f43fa7c74b595`, and PR78 historical
reconciliation `5cf1632e7f0e850823de462ac94e0d670ed6fa3a`.
Both sets of semantics are retained. The integration does not replace the
compiler aggregate, move a Host, create a target, or provision a tunnel.

## Controller-only replacement (authorized Work procedure)

1. Wait for independent acceptance of the exact integrated source and its
   combined hosted regression. Build/select the exact corresponding
   Host-deploy wheel using the existing private artifact-transfer procedure.
   Obtain the reviewed source revision and wheel SHA-256; verify the
   transferred wheel before installing. No operational state goes to GitHub.
2. Renew the sole-operator fence. Keep the existing gateway consumer stopped,
   queue submission disabled, and exclude all other administrative writers.
   Establish the safe controller replacement boundary without cancelling,
   replaying, or altering any target command. Retain the existing rollback
   wheel/runtime and an externally fenced private backup of the **entire**
   durable gateway state root, including requests, retirement receipts,
   separate operation send intents, stage reservations, ownership,
   workspaces, adoptions, any SSH workspaces and all command/job records.
   Preserve configuration, credentials, selected runtime paths, permissions,
   and any existing target state. Never use a copied state as a competing writer.
3. Use the actual installed service's existing verified interpreter and
   console script. Check compatibility with that runtime's installed
   dependencies, record the exact artifact, and use the existing approved
   replacement procedure; for an existing separately managed Python runtime
   the supported in-place command is:

   ```sh
   sha256sum "$VERIFIED_WHEEL"
   "$GATEWAY_PYTHON" -m pip install --no-deps --force-reinstall "$VERIFIED_WHEEL"
   "$GATEWAY_CLI" --help
   "$GATEWAY_CLI" --state-directory "$STATE" registry-workspaces
   "$GATEWAY_CLI" --state-directory "$STATE" historical-inspect
   ```

   Set GATEWAY_PYTHON, GATEWAY_CLI, and STATE from the actual selected service
   configuration, not from the client environment. Compare the wheel digest
   to the independently reviewed artifact before replacement. Verify help
   exposes both registry SSH and historical operations, and independently
   compare retained workspace/Host identities, known command IDs and
   historical evidence to the frozen state. Do not change service configuration
   or reselect a Host merely because the controller code has changed.
4. Follow [historical reconciliation](gateway-historical-reconciliation.md)
   for read-only review. Separately authorized, independently reviewed
   eligible records can be retired only with their exact reviewed evidence
   digest and reference. An unresolved historical submitted Project with a
   pending observation still requires matching terminal or quiet-state
   evidence; no force-retire or replay. The native service restart remains
   on HOLD until that evidence and all other existing active-record
   prerequisites are satisfied. Do not use reconcile as a dry run. Keep
   original records and receipts together. After receipts are published,
   **never** restart an older binary that does not enforce them; rollback
   requires a compatible runtime and preservation of current evidence,
   not deletion of receipts or restoration of a stale ledger.
5. Existing SSM command submission and inspection use the same retained
   selection and IDs. Follow [SSH Pass 2](registry-operator-pass2.md) only for
   a separately authorized existing noncompiler SSH target; no target
   installation, new registration or reverse tunnel is required for the
   controller-only replacement. Existing [Pass 1 custody](registry-operator-pass1.md)
   and direct-workspace procedures remain applicable.

The combined source workflow uses the unchanged disposable hosted OpenSSH
and systemd fixture, exercises SFTP, all accepted historical and selected
SSM/custody regressions, and verifies that an actual SSH command/transfer
can coexist with a historical retirement receipt that still refuses
duplicate gateway-request admission and changed original evidence.
