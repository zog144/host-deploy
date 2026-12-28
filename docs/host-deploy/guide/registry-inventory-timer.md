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
