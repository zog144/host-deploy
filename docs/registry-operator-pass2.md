# Host-registry SSH command transport — Pass 2

Stacked on the narrow handoff-recovery successor of Pass 1 PR76 exact
`eb8ebe9855601a19dc07277976ad8564e1757f9f` (independent re-review pending). Source candidate only;
native acceptance and reverse-tunnel installation are separate. Do not
replace or migrate the operating AWS compiler Host.

## Registration contract and installation

Reuse the existing authorized OS operator on Host-registry and the same
private durable gateway state root (normally
`/var/lib/host-deploy-gateway`). Install the exact independently accepted
Host-deploy wheel on the registry controller and in the selected target
Python runtime. Use system OpenSSH client (including SFTP) and target
OpenSSH server plus systemd. No additional server daemon, compilation
account, signing authority, webhook, GitHub operational store, or
compiler aggregate replacement is required by this increment.

An authorized administrator first positively identifies an **existing**
Host and selected login. Obtain its machine-id and exact Ed25519 public
SSH host key via a trusted existing administrative path, not an unverified
ssh-keyscan result. The target must have a unique machine-id and unique
host key (do not copy these from a cloned machine). Establish a new
canonical 32-lowercase-hex workspace identifier, recorded by the operator.
It is not an EC2 instance identifier and never triggers provisioning.
On the target, create an existing durable canonical private directory
owned by the selected login, mode 0700, e.g.
`/home/user/.local/state/host-deploy-ssh` (use the actual home and UID/GID).
Provision the existing login public key through existing SSH account policy.
Keep the private key only in its authorized registry operator's private,
canonical mode-0600 file; no private key bytes in registration or logs.

Publish the following root-owned, mode-0644 (not group/other writable)
record at `/etc/zog/host-deploy-ssh.json` on that Host. Its entire ancestor
chain must be root-owned and not group/other writable; the selected login
must be able to read the record. Replace illustrative values with actual
approved values:

```json
{
  "schema": 1,
  "workspace_id": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
  "target_id": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
  "login": "user",
  "uid": 1000,
  "gid": 1000,
  "state_directory": "/home/user/.local/state/host-deploy-ssh"
}
```

`target_id` is exactly the local `/etc/machine-id` (32 lowercase hex);
the helper compares both the protected configuration and actual
effective UID/GID/login. The administrator must explicitly select the
correct existing account. A normal nonroot login needs an operational
persistent user systemd manager, including linger (authorized administrator
may run `loginctl enable-linger user` for the **existing** selected user).
The helper uses `systemd-run --user` in that case, or the system manager
only for an already-authorized root SSH login. Existing approved
privilege escalation can be invoked explicitly in scripts, e.g.
`sudo -n ...` where already authorized. Do not grant new blanket sudo
privileges or use a different compilation principal. A successful probe
requires manager readiness and, for nonroot, linger. A managed service
executes the finite shell script as that same login; login session,
SSH TCP connection, and operator client are not the service lifetime.
No automatic execution after target reboot.

Create a private registry-administrator-reviewed JSON file with exactly
these keys:

```json
{
  "transport": "ssh",
  "workspace_id": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
  "target_id": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
  "endpoint": "127.0.0.1",
  "port": 22001,
  "login": "user",
  "identity_file": "/var/lib/host-deploy-gateway/keys/target-a",
  "host_key": "ssh-ed25519 REPLACE_WITH_EXACT_BASE64_PUBLIC_KEY",
  "python": "/absolute/installed/runtime/bin/python"
}
```

Set endpoint to the authorized directly reachable DNS name/IP and port,
or exactly the registry loopback address and assigned reverse listening
port. `python` is the actual absolute selected interpreter containing the
installed Host-deploy wheel; no shell expansions or remote PATH lookup.
The host key is the complete type + base64 public key without a comment;
this increment supports Ed25519 exact pins, not host CA or TOFU.
No ambient OpenSSH configuration, proxy, agent, connection multiplexing,
password/interactive fallback, key updates or alternate transport.
OpenSSH verifies the target host key **before** login or command.
The target then independently checks machine, workspace and account.
Registration of a different workspace for the same machine, pinned
key or endpoint is refused. Changing a registration is also refused;
key rotation or transfer to another registry requires a separately
reviewed custody procedure, not overwriting registration or replaying
old IDs.

As the same existing authorized registry OS operator:

```sh
STATE=/var/lib/host-deploy-gateway
host-deploy-gateway --state-directory "$STATE" registry-register-ssh "$PRIVATE_REGISTRATION"
host-deploy-gateway --state-directory "$STATE" registry-workspaces
host-deploy-gateway --state-directory "$STATE" registry-status "$WORKSPACE_ID"
host-deploy-gateway --state-directory "$STATE" registry-enable "$WORKSPACE_ID"
```

Registration probes the exact pre-existing target and atomically
publishes its immutable registration; equal re-registration is
idempotent. Selection separately probes and binds the registration.
SSH workspaces are stored under `ssh-workspaces/<workspace_id>` in the
same permanent gateway directory, deliberately separate from AWS
workspaces so no existing SSM, adoption, webhook or compiler RPC path
can interpret an SSH target as EC2. Workspace identity is globally
exclusive across the two namespaces: registration, SSM handoff and
lost-workspace adoption check reservations under the same ownership lock
before publishing custody or submitting a remote adoption marker. A
canonical destination or retained prepared legacy handoff/adoption also
reserves its workspace ID even when ordinary listing does not yet expose
it. Hidden unpublished SSH staging is not a completed registration.
Never reuse a workspace ID for another transport; absence from the
completed-workspace listing is not proof that an ID is unreserved.
If a conflicting archive is already retired, preserve it for authorized
reconciliation; do not overwrite the existing registration or command
records. Existing SSM workspace custody, handoff/checkpoint, command IDs,
and direct legacy operation remain unchanged. SSH registrations and command records are backed up as part
of the **complete** externally writer-fenced registry state; Pass 1
portable AWS checkpoints do not export SSH records or credential files.
Preserve the target durable state directory too. Do not use restored
copies as simultaneous writers or recreate a missing target/workspace.
Do not clear either ledger to retry an uncertain command.

## Submission and recovery

Use the unchanged central operator interface via an authorized registry
administrative session; different clients need no local workspace copy.

```sh
printf '%s\n' 'printf "%s\n" registry-ssh-test' |
  host-deploy-gateway --state-directory "$STATE" registry-command-submit \
    "$WORKSPACE_ID" "$REQUEST_ID" --seconds 120
host-deploy-gateway --state-directory "$STATE" registry-command-status "$WORKSPACE_ID" "$REQUEST_ID"
host-deploy-gateway --state-directory "$STATE" registry-command-observe "$WORKSPACE_ID" "$REQUEST_ID"
```

Use a fresh canonical 32-lowercase-hex request ID for every new intended
execution, and reuse exactly the same ID, script and timeout to inspect
or retry a client request. The Pass 1 script and execution limits remain
24 KiB UTF-8 and 1–86400 seconds. Do not include secrets in script or
output: both private ledgers retain intent and target output.

Before any SSH submission the registry fsyncs its intent and attempted
phase. SSH ID is the SHA-256 of the canonical workspace/request identity;
the target independently derives it and binds it to the full target
intent (including target identity, login, exact script and timeout).
The target fsyncs its intent before the single `systemd-run --no-block`
call. A worker can claim that intent only once, under the target lock,
before running bash; repeated IDs with the same intent return the
existing receipt, differing intent is refused. Finite execution uses
the existing systemd transient-unit pattern (Type=exec,
KillMode=control-group, RuntimeMaxSec, Restart=no); both output streams
are drained, each retained up to 128 KiB. A normal exit returns Success
or Failed with the actual return code; timeout returns TimedOut / 124.

A disconnected/lost reply is not a failed execution and does not allow
replay. `submission_uncertain` includes the deterministic
`recoverable_command_id`. An explicit observe reads the target record
and verifies its exact ID, target identity and intent digest. A matched
durable receipt reconciles the central phase to submitted; absence or
connection error leaves the uncertainty intact. A submitted command
can still be Pending/InProgress/Unknown/Interrupted, not necessarily
successful. Existing terminal output survives registry process restart,
SSH disconnection and target reboot. Nonterminal old-boot intent is
Interrupted; a missing/nonactive unit or ambiguous launch is Unknown.
Even observing no target record does **not** prove nonexecution. Never
generate another request ID to bypass uncertain execution. If the
target state or central state is lost, reconcile externally under
operator authorization; no automatic execution replay or recreation.

## Explicit file staging for later migration

Use the same pinned SSH key, target login and selected endpoint; no new
artifact service. The registry operator uses SFTP to stage exact bytes:

```sh
host-deploy-gateway --state-directory "$STATE" registry-file-transfer \
    "$WORKSPACE_ID" upload "$REGISTRY_SOURCE_FILE" "$TARGET_NEW_STAGING_FILE"
host-deploy-gateway --state-directory "$STATE" registry-file-transfer \
    "$WORKSPACE_ID" download "$REGISTRY_NEW_STAGING_FILE" "$TARGET_SOURCE_FILE"
```

The path order is always registry-local then target-remote. Paths
must be explicit canonical absolute names with no spaces/globs/traversal.
The target is probed before transfer; both connections use the same
strict pin. SFTP runs in batch mode, with no automatic retry. Only the
gateway JSON result is written on standard output; SFTP errors remain
on standard error. This is
**single-file byte staging**, not installation, atomic promotion,
filesystem metadata preservation or compiler migration. Reserve a fresh
private target staging filename with external writer exclusion before
upload (SFTP put can overwrite an existing filename); download refuses
an existing local destination. Interrupted transfers may leave partial
files, so use a new staging name and independently compare SHA-256,
length and the existing migration evidence/custody requirements. Do not
promote an unverified file. Authorized privilege escalation, filesystem
archive creation/extraction and compiler adoption remain the existing
separate procedures.

## Minimum Host-install reverse SSH provisioning handoff (future pass)

* Install/protect the target runtime, existing SSH login authorization,
  machine identity and protected target configuration above; verify the
  correct login's persistent systemd manager and durable state.
* Use a separately authorized outbound tunnel key for the Host-registry
  connection, not the command-login key. Use an existing appropriate
  registry account and narrowly restrict that key to remote TCP forwarding
  for its unique assigned loopback listen port (no shell, TTY, agent,
  X11 or additional forwarding). Keep `GatewayPorts no` and restrict
  `PermitListen`/authorized-key `permitlisten` to
  `127.0.0.1:<assigned-port>`; do not expose the target SSH listener
  publicly on Host-registry. Verify exact registry host key on the target.
* Supervise the outbound SSH connection under the existing target
  systemd service configuration, with `ssh -N -T`,
  `ExitOnForwardFailure=yes`, finite keepalive settings, and
  `-R 127.0.0.1:<assigned-port>:127.0.0.1:22` (substitute actual target
  local sshd port). Restart on failure with bounded backoff across LTE
  loss/reboot; enforce one assigned port per existing registered target.
  No additional Host or account is implied; verify actual existing
  authentication authority before provisioning.
* Register the same target's independent pinned **target sshd** host
  key on registry, not the registry tunnel server's key. A tunnel
  reconnect must not alter either ledger or trigger command replay.
  No tunnel, key, account, service or port is configured here.

Native acceptance must independently verify the exact installed wheel,
existing authorized registry operator, target machine/login and pin,
private durable paths, systemd manager, actual authorized privilege
configuration, two clients, disconnected SSH session and recovery,
duplicate refusal and transfer byte verification on a separately
authorized noncompiler test Host. The source regression runs only in
local temporary directories and a disposable hosted loopback fixture.
