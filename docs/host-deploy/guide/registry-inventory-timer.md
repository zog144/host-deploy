# AWS Host-registry inventory service and timer

A native AWS Host-registry needs recurring AWS inventory observations even
when no browser session is open. The Station-access command
`scan_host_inventory` refreshes the default AWS account's enabled regions and
instance observations. The central Network-register DNS reconciler independently
uses recent successful inventory and signed Host-address evidence before
considering DNS changes. An old inventory can block otherwise healthy dynamic
DNS assignments, including Hosts whose public IP changes after reboot.

The packaged units are:

- `src/zog/host_deploy/zog-host-inventory.service`: one-shot scan using the
  existing unprivileged Station-access account and its installed Python runtime.
- `src/zog/host_deploy/zog-host-inventory.timer`: scan 30 seconds after boot,
  then three minutes after each scan finishes, with 15 seconds accuracy.
  The scan times out after 120 seconds. A slow or failed scan may leave evidence
  too old to publish; the DNS freshness check must not be relaxed.

Both files are included in component and aggregate package-data manifests.
They are a native Host-registry deployment step, not an automatic side effect
of installing the Python package, and must not be enabled for ordinary
development/compiler Hosts, residential Hosts, or the controller-managed
Station-access application composition. No DNS writer, provider credential,
DNS assignment, or AWS account is created or selected by these units.

## Install when creating or replacing the native registry

On the reviewed active registry only, before enabling its single DNS writer:

1. Restore/migrate the intended Station-access persistent state, vault and
   DNS controller configuration through their existing supported procedures.
   Fence the previous registry writer. Do not restore a stale database over
   newer decisions, reset its ownership ledger, or create a second writer.
2. Verify the existing `station-access` account and group, the native Python
   environment at `/opt/station-access/venv/bin/python`, state directory
   `/var/lib/station-access`, and
   `/var/lib/station-access/dns-controller/configuration.json`. The units
   select this native layout explicitly. A different layout or identity
   requires a reviewed deployment adaptation, not invented accounts.
3. Attach the reviewed AWS instance role to the registry. The scanner uses
   boto3's default credential chain and the existing read-only inventory
   permissions (`ec2:DescribeRegions`, `ec2:DescribeInstances`; see
   Station-access's `deployment/inventory-policy.json`). It also observes
   its account through STS. No static AWS access key is needed in the unit.
4. Check for any existing scan scheduler (including cron) and existing unit
   files or overrides. Do not overwrite an unrelated service or run multiple
   schedulers. The management command also serializes scans using the
   persistent `host-inventory.lock`.
5. From the exact reviewed Host-deploy source checkout on the registry, as
   the administrator, install its two units:

   ```sh
   unit_dir=src/zog/host_deploy
   sudo install -o root -g root -m 0644 "$unit_dir/zog-host-inventory.service" /etc/systemd/system/
   sudo install -o root -g root -m 0644 "$unit_dir/zog-host-inventory.timer" /etc/systemd/system/
   # On SELinux systems, restore the normal systemd unit labels if necessary.
   sudo systemd-analyze verify /etc/systemd/system/zog-host-inventory.{service,timer}
   sudo systemctl daemon-reload
   sudo systemctl start zog-host-inventory.service
   sudo systemctl show zog-host-inventory.service -p Result -p ExecMainStatus
   sudo systemctl enable --now zog-host-inventory.timer
   sudo systemctl is-enabled zog-host-inventory.timer
   sudo systemctl is-active zog-host-inventory.timer
   sudo systemctl list-timers --all zog-host-inventory.timer
   ```

   The same files can be extracted from the exact installed Host-deploy
   package resources, instead of a source checkout. Verify file provenance
   before installing. Stop if verification or the initial scan fails.
6. Check the Hosts page for successful global/account region discovery and
   regional scans; check the service journal for subsequent scheduled runs.
   Run the existing DNS worker in inspection mode and confirm current signed
   evidence and the intended destination/membership before authorizing any
   provider writes. Inventory success is not a DNS write or proof of provider
   permissions, destination ownership, or public propagation.

## Optional: enable the reviewed central DNS writer

The Network-register shared scheduled worker is a **separate** service and
timer, initially inspect-only. The inventory units do not change its mode.
On a native Station-access registry, after the owner explicitly authorizes
provider writes and the previous writer is fenced, verify that:

- The selected controller is active/shared, credentials and the existing
  vault are readable under the actual service identity, the intended
  destination(s) and membership are reviewed, and no unresolved operation
  remains. Check those destinations rather than assuming an acceptance-test
  namespace is a production namespace. Do not infer ownership of existing
  provider records or automatically assign every discovered Host.
- The real `zog-shared-dns-worker.service` in **inspection** mode succeeds
  with fresh signed and AWS inventory evidence. A manually constructed
  environment may omit the dedicated vault configuration and is not equivalent
  to the service's environment. Never print or copy provider secrets.
- The source-selected Network-register worker has the supported `--apply`
  option and the actual unit uses the native systemd account, environment
  file and command shown below. If not, review the new layout before using
  this example. Do not replace unknown service overrides.

For the documented native layout, stop the existing DNS timer, let any active
worker finish, and run a final inspection. The SQLite database uses a rollback
journal adjacent to the database, and the worker's reconciliation updates
the Station-access assignment projection. Write access to the DNS ledger and
receipt directory alone is therefore insufficient.

Install this **opt-in, root-owned** drop-in (mode 0644) at
`/etc/systemd/system/zog-shared-dns-worker.service.d/20-provider-writes.conf`
only after reviewing the existing effective unit and verifying the paths.
This example keeps the existing user/group, environment file, and
`ProtectSystem=strict`, grants access to native application state for the
SQLite journal, and explicitly keeps the provider vault, signing authority
and deployment secrets read-only:

```ini
[Service]
ExecStart=
ExecStart=/opt/station-access/venv/bin/python -B -m zog.network_register.scheduled_worker --receipt-dir /var/lib/station-access/dns-worker-runs --apply
ReadWritePaths=/var/lib/station-access
ReadOnlyPaths=/var/lib/station-access/vault /var/lib/station-access/managed-authority /var/lib/station-access/deployment-secrets.json
```

Do not create missing keys, vaults or controller state to satisfy these paths.
The drop-in does not change the existing destination selection, grant provider
credentials, or circumvent the signed evidence gate. Restore the correct
SELinux labels where applicable. Verify the effective unit, run one finite
write cycle, inspect its durable receipt and matching registry/ledger
projection, and only then resume the existing timer:

```sh
sudo systemd-analyze verify /etc/systemd/system/zog-shared-dns-worker.{service,timer}
sudo systemctl daemon-reload
sudo systemctl show zog-shared-dns-worker.service -p ExecStart -p User -p Group -p ProtectSystem -p ReadWritePaths -p ReadOnlyPaths
sudo systemctl start zog-shared-dns-worker.service
sudo systemctl show zog-shared-dns-worker.service -p Result -p ExecMainStatus
sudo journalctl -u zog-shared-dns-worker.service -n 20 --no-pager
# After successful, reviewed result and authoritative DNS readback:
sudo systemctl enable --now zog-shared-dns-worker.timer
sudo systemctl list-timers --all zog-shared-dns-worker.timer
```

A successful apply receipt is not a substitute for checking the intended DNS
names at their authoritative nameservers. An uncertain or conflicting
provider result requires the existing supported operation recovery; do not
replay it or automatically reverse a provider write. To return to inspection
mode, fence the timer, wait for the worker to be inactive, remove only this
specific opt-in drop-in, reload systemd, and verify the effective command and
an inspection receipt before resuming the timer. Preserve all ledgers and
receipts. The write-mode choice is a deployment policy, not an automatic
package installation action.

## Operation and recovery

```sh
sudo systemctl status zog-host-inventory.timer
sudo journalctl -u zog-host-inventory.service --since today
sudo systemctl start zog-host-inventory.service
```

The timer recovers across reboot and later scans retry on temporary connectivity
or AWS API failure. The service exits nonzero on incomplete scans; do not hide
those failures or manufacture fresh observation timestamps. If a scan is
already running, let it finish.

To retire this scheduler (for example when fencing an old registry), disable
the timer and let any in-flight scan finish or stop the service explicitly:

```sh
sudo systemctl disable --now zog-host-inventory.timer
sudo systemctl stop zog-host-inventory.service
```

This does not pause or enable the separate DNS writer. Preserve the existing
Station-access state and DNS custody; writer fencing and activation have their
own procedures. The unit files may then be removed and systemd reloaded if
the registry role is being decommissioned.

The native unit pair is kept separate from Station-access's quarantined legacy
DNS/deployment-job timers and from the controller-owned station evaluator.
Do not re-enable any of those historical fixtures as a substitute.
