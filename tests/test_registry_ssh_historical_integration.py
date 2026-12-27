"""Combined installed-runtime regression on the opt-in hosted SSH fixture."""
import json
import os
from pathlib import Path
import subprocess
import time
import uuid

import pytest

from zog.host_deploy.gateway import historical, ledger
from test_gateway_historical_reconciliation import request, store_state, contents


@pytest.mark.skipif(not os.environ.get("ZOG_SSH_SOURCE_FIXTURE"),
                    reason="requires isolated hosted SSH/systemd fixture")
def test_retired_gateway_identity_and_live_ssh_share_controller():
    root = Path(os.environ["ZOG_SSH_SOURCE_FIXTURE"])
    config = root / "registry.json"
    wid = json.loads(config.read_text())["workspace_id"]
    # The earlier installed SSH test has finished; use a fresh disposable
    # registry ledger, not a second active writer to a production workspace.
    state = root / "integrated-registry"
    state.mkdir(mode=0o700)
    cli = ["host-deploy-gateway", "--state-directory", str(state)]

    def invoke(*args, script=None, check=True):
        return subprocess.run([*cli, *args], input=script, text=True,
                              capture_output=True, check=check)

    def command(*args, script=None):
        return json.loads(invoke(*args, script=script).stdout)

    rid = uuid.uuid4().hex
    directory, _ = store_state(state, request(rid))
    original = contents(directory)
    row = command("historical-inspect", rid)[0]
    assert row["classification"] == "obsolete_candidate"
    args = ("historical-retire", rid, "--evidence-sha256", row["evidence_sha256"],
            "--review-reference", "combined-source-fixture", "--confirm-obsolete")
    receipt = command(*args)
    receipt_path = historical.retirement_path(state, rid)
    receipt_bytes = receipt_path.read_bytes()

    # The accepted SSH path must not replace, bypass or invalidate the
    # historical request namespace and its durable identity tombstone.
    command("registry-register-ssh", str(config))
    command("registry-enable", wid)
    assert wid in command("registry-workspaces")["workspaces"]
    assert command("reconcile") == {"requests": 0}
    assert command(*args) == receipt
    refused = invoke("request", rid, check=False)
    assert refused.returncode != 0 and "retired" in refused.stderr
    with pytest.raises(ledger.LedgerConflict, match="retired"):
        ledger.accept(state, request(rid, historical_form=False),
                      message_id="duplicate", receive_count=1)

    # The separately scoped operator request is legitimate and runs over
    # real OpenSSH to the installed target's systemd worker.
    req = uuid.uuid4().hex
    script = "printf combined-ssh"
    initial = command("registry-command-submit", wid, req, "--seconds", "10", script=script)
    assert initial["phase"] == "submitted"
    for _ in range(100):
        final = command("registry-command-observe", wid, req)
        observation = final["observation"]
        if observation and observation["Status"] in {"Success", "Failed", "TimedOut"}:
            break
        time.sleep(.2)
    else:
        pytest.fail("installed SSH command did not finish")
    assert observation["Status"] == "Success"
    assert observation["ResponseCode"] == 0
    assert observation["StandardOutputContent"] == "combined-ssh"
    assert command("registry-command-submit", wid, req, "--seconds", "10",
                   script=script)["command_id"] == initial["command_id"]

    source, staged, received = (root / name for name in
                                ("combined-source", "combined-staged", "combined-received"))
    source.write_bytes(b"combined transfer\x00\xff")
    command("registry-file-transfer", wid, "upload", str(source), str(staged))
    command("registry-file-transfer", wid, "download", str(received), str(staged))
    assert received.read_bytes() == source.read_bytes()

    # Each CLI call starts a new controller process. Reconciliation still
    # checks the same proof, and byte changes still fail closed.
    assert command("reconcile") == {"requests": 0}
    assert contents(directory) == original
    assert receipt_path.read_bytes() == receipt_bytes
    assert historical.verified_retirement(state, rid) == receipt
    state_path = directory / "state.json"
    state_path.write_bytes(original["state.json"] + b"\n")
    changed = invoke("reconcile", check=False)
    assert changed.returncode != 0 and "evidence differs" in changed.stderr
    state_path.write_bytes(original["state.json"])
    assert command("reconcile") == {"requests": 0}
    assert receipt_path.read_bytes() == receipt_bytes
