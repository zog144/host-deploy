"""No AWS calls: exercise actual gateway entry point and retirement boundaries."""
import hashlib
import json
import subprocess

import pytest

from zog.host_deploy.gateway import consumer, historical, ledger, protocol
from zog.host_deploy.workspace import save

RID = "1" * 32
OTHER = "2" * 32
WORKSPACE = "3" * 32
AT = "2026-01-01T00:00:00Z"
ORIGIN = {"repository": "zog144/host-deploy", "issue_number": 1, "trigger_actor": "operator"}


def request(rid=RID, *, historical_form=True):
    value = {"schema": 1, "request_id": rid, "workspace_id": WORKSPACE,
             "operation": "build.submit", "origin": ORIGIN,
             "parameters": {"lane": "test", "task": "graphics-fonts-image-v1"
                            if historical_form else "xcb-support-image-v1"}}
    if not historical_form:
        value["source"] = {"repository": "zog144/image-build", "commit": "4" * 40}
    return value


def store_state(root, value, transitions=()):
    # Construct original PR64 bytes/history without submitting via current admission.
    state = {"schema": 1, "request_id": value["request_id"], "request": value,
             "request_sha256": hashlib.sha256(protocol.canonical_bytes(value)).hexdigest(),
             "states": dict(protocol.INITIAL_STATES), "history": []}
    for stage, target in (("acceptance", "accepted"), ("admission", "pending"), *transitions):
        before = protocol._apply(state["states"], stage, target)
        state["history"].append({"stage": stage, "from": before, "to": target, "at": AT})
    directory = root / "requests" / value["request_id"]
    save(directory / "state.json", state)
    save(directory / "transport.json", {"schema": 1, "request_id": value["request_id"],
         "request_sha256": state["request_sha256"], "first_seen_at": AT,
         "deliveries": [{"message_id": "original", "receive_count": 1, "last_seen_at": AT}],
         "acknowledgement": "acked", "acknowledgement_at": AT})
    return directory, state


def retire(root, rid=RID, *, digest=None, reference="review-1"):
    if digest is None:
        digest = historical.inspect(root, rid)[0]["evidence_sha256"]
    return historical.retire(root, rid, evidence_sha256=digest,
                             review_reference=reference, confirm_obsolete=True)


def contents(directory):
    return {str(p.relative_to(directory)): p.read_bytes()
            for p in directory.rglob("*") if p.is_file() and p.name != "request.lock"}


def test_inspection_is_read_only_and_historical_admission_remains_refused(tmp_path):
    directory, _ = store_state(tmp_path, request())
    before = contents(tmp_path)
    row = historical.inspect(tmp_path)[0]
    assert row["schema"] == "historical-pr64-v1"
    assert row["classification"] == "obsolete_candidate"
    assert "source" not in row["request_shape"]["known_fields"]
    assert not (directory / "request.lock").exists()
    assert contents(tmp_path) == before
    with pytest.raises(protocol.RequestProtocolError):
        ledger.accept(tmp_path, request(), message_id="one", receive_count=1)


def test_historical_toolchain_schema_and_unknown_are_distinguished(tmp_path):
    value = request()
    value.update(operation="toolchain.inspect", parameters={"lane": "test", "operation_id": OTHER})
    store_state(tmp_path, value)
    unknown = request(OTHER)
    unknown["extra_field"] = "hidden"
    store_state(tmp_path, unknown)
    rows = historical.inspect(tmp_path)
    assert rows[0]["schema"] == "historical-pr64-v1"
    assert rows[1]["classification"] == "uncertain"
    assert rows[1]["request_shape"]["unknown_field_count"] == 1
    assert "hidden" not in json.dumps(rows)
    with pytest.raises(ValueError, match="uncertain"):
        retire(tmp_path, OTHER)


def test_restart_excludes_retired_and_preserves_identity_and_bytes(tmp_path, monkeypatch):
    directory, _ = store_state(tmp_path, request())
    active, _ = store_state(tmp_path, request(OTHER, historical_form=False))
    original = contents(directory)
    with pytest.raises(ledger.LedgerConflict, match="historical-inspect"):
        ledger.reconcile_all(tmp_path)
    assert not (active / "admission.json").exists()
    receipt = retire(tmp_path)
    assert receipt == retire(tmp_path)
    assert contents(directory) == original
    assert len(ledger.reconcile_all(tmp_path)) == 1
    assert (active / "admission.json").exists()
    assert historical.inspect(tmp_path, RID)[0]["classification"] == "obsolete"
    assert ledger.summary(tmp_path)["retired_requests"] == 1
    with pytest.raises(ledger.LedgerConflict, match="retired"):
        ledger.accept(tmp_path, request(historical_form=False),
                      message_id="two", receive_count=1)
    with pytest.raises(ledger.LedgerConflict, match="retired"):
        ledger.load_request(tmp_path, RID)
    # The opt-in supervisor must also exclude archived request identities.
    obj = object.__new__(consumer.GatewayConsumer)
    obj.state_directory = tmp_path
    obj.approved_generic_catalogue = {}
    obj.approved_catalogue_identity = "sha256:" + "f" * 64
    seen = []
    original_load = consumer.load_request
    def check(root, rid):
        seen.append(rid)
        return original_load(root, rid)
    monkeypatch.setattr(consumer, "load_request", check)
    assert obj._advance_one_reviewed() is None
    assert seen == [OTHER]


def test_changed_evidence_and_conflicting_retirement_refused(tmp_path):
    directory, _ = store_state(tmp_path, request())
    digest = historical.inspect(tmp_path)[0]["evidence_sha256"]
    transport = json.loads((directory / "transport.json").read_text())
    transport["deliveries"][0]["receive_count"] = 2
    save(directory / "transport.json", transport)
    with pytest.raises(ValueError, match="changed"):
        retire(tmp_path, digest=digest)
    receipt = retire(tmp_path)
    with pytest.raises(ValueError, match="another review"):
        retire(tmp_path, reference="different")
    save(directory / "state.json", {"changed": True})
    with pytest.raises(ValueError, match="evidence differs"):
        ledger.reconcile_all(tmp_path)
    assert historical.retirement_path(tmp_path, RID).exists()
    assert receipt["disposition"] == "obsolete"


@pytest.mark.parametrize("phase", ["prepared", "submitting", "submission_uncertain", "submitted"])
def test_active_and_uncertain_dispatch_never_retired(tmp_path, phase):
    directory, state = store_state(tmp_path, request(), (
        ("admission", "admitted"), ("dispatch", "prepared")))
    binding, digest = ledger._detached_json({"request_id": RID, "workspace_id": WORKSPACE}, "binding")
    dispatch = {"schema": 1, "request_id": RID, "request_sha256": state["request_sha256"],
                "binding": binding, "binding_sha256": digest, "phase": phase, "prepared_at": AT}
    if phase != "prepared":
        dispatch["attempt_started_at"] = AT
    if phase == "submission_uncertain":
        dispatch.update(uncertainty_at=AT, error="lost reply")
    if phase == "submitted":
        dispatch.update(command_id="command-1", submitted_at=AT)
    save(directory / "dispatch.json", dispatch)
    row = historical.inspect(tmp_path)[0]
    assert row["classification"] in {"active", "uncertain"}
    with pytest.raises(ValueError, match="no retirement"):
        retire(tmp_path)
    assert not historical.has_retirement(tmp_path, RID)


def test_failed_terminal_dispatch_preserves_command_and_remote_result(tmp_path):
    directory, state = store_state(tmp_path, request(), (
        ("admission", "admitted"), ("dispatch", "prepared"), ("dispatch", "submitted"),
        ("completion", "pending"), ("completion", "failed")))
    binding, digest = ledger._detached_json({"request_id": RID, "workspace_id": WORKSPACE}, "binding")
    save(directory / "dispatch.json", {"schema": 1, "request_id": RID,
         "request_sha256": state["request_sha256"], "binding": binding, "binding_sha256": digest,
         "phase": "submitted", "prepared_at": AT, "attempt_started_at": AT,
         "command_id": "command-1", "submitted_at": AT})
    result, digest = ledger._detached_json({"status": "failed"}, "result")
    save(directory / "remote-result.json", {"schema": 1, "request_id": RID, "command_id": "command-1",
         "result": result, "result_sha256": digest, "completion": "failed", "recorded_at": AT})
    before = contents(directory)
    assert historical.inspect(tmp_path)[0]["classification"] == "completed"
    retire(tmp_path)
    assert contents(directory) == before
    assert ledger.reconcile_all(tmp_path) == []


@pytest.mark.parametrize("after_publication", [False, True])
def test_interrupted_retirement_exact_retry(tmp_path, monkeypatch, after_publication):
    directory, _ = store_state(tmp_path, request())
    before = contents(directory)
    digest = historical.inspect(tmp_path)[0]["evidence_sha256"]
    def interrupted(path, receipt):
        if after_publication:
            save(path, receipt)
        else:
            # Simulate an uncommitted staging file left by a killed writer.
            (path.parent / ("." + path.name + "-interrupted")).write_text("partial")
        raise OSError("interrupted")
    with monkeypatch.context() as patch:
        patch.setattr(historical, "save", interrupted)
        with pytest.raises(OSError, match="interrupted"):
            retire(tmp_path, digest=digest)
    assert historical.has_retirement(tmp_path, RID) == after_publication
    first = retire(tmp_path, digest=digest)
    assert first == retire(tmp_path, digest=digest)
    assert contents(directory) == before
    assert ledger.reconcile_all(tmp_path) == []


def test_exclusive_dispatcher_and_installed_cli(tmp_path):
    store_state(tmp_path, request())
    with ledger.dispatcher_lock(tmp_path):
        with pytest.raises(RuntimeError, match="another gateway dispatcher"):
            retire(tmp_path)
    # Entry point is installed by the scoped CI workflow.
    command = ["host-deploy-gateway", "--state-directory", str(tmp_path)]
    row = json.loads(subprocess.check_output(command + ["historical-inspect", RID], text=True))[0]
    args = command + ["historical-retire", RID, "--evidence-sha256", row["evidence_sha256"],
                      "--review-reference", "review-1", "--confirm-obsolete"]
    receipt = json.loads(subprocess.check_output(args, text=True))
    assert receipt["request_id"] == RID
    assert json.loads(subprocess.check_output(command + ["reconcile"], text=True)) == {"requests": 0}


def test_historical_send_intent_outside_request_tree_is_not_unstarted(tmp_path):
    _, _ = store_state(tmp_path, request())
    operation = "a" * 32
    path = tmp_path / "generic-operation-send-intents" / (RID + "--" + operation + ".json")
    save(path, {"schema": "host-deploy-generic-operation-send-once-v1", "request_id": RID})
    row = historical.inspect(tmp_path)[0]
    assert row["classification"] == "uncertain"
    assert any(item["path"] == "gateway/generic-operation-send-intents/" + path.name
               for item in row["evidence"])
    with pytest.raises(ValueError, match="uncertain"):
        retire(tmp_path)
    assert path.exists()


def test_actual_startup_skips_retired_without_queue_or_execution(tmp_path, monkeypatch):
    store_state(tmp_path, request())
    receipt = retire(tmp_path)
    # New service instance reaches its poll boundary after startup recovery.
    obj = object.__new__(consumer.GatewayConsumer)
    obj.state_directory = tmp_path
    seen = []
    class StopPoll(Exception):
        pass
    def poll():
        seen.append("poll")
        raise StopPoll
    monkeypatch.setattr(obj, "poll_once", poll)
    with pytest.raises(StopPoll):
        obj.run()
    assert seen == ["poll"]
    assert historical.verified_retirement(tmp_path, RID) == receipt


@pytest.mark.parametrize("after_publication", [False, True])
def test_process_disappearance_at_retirement_publication(tmp_path, after_publication):
    directory, _ = store_state(tmp_path, request())
    before = contents(directory)
    digest = historical.inspect(tmp_path)[0]["evidence_sha256"]
    script = """
import os, sys
from zog.host_deploy.gateway import historical
from zog.host_deploy.workspace import save
def interrupt(path, receipt):
    if sys.argv[4] == 'yes':
        save(path, receipt)
    else:
        (path.parent / ('.' + path.name + '-abandoned')).write_text('partial')
    os._exit(73)
historical.save = interrupt
historical.retire(sys.argv[1], sys.argv[2], evidence_sha256=sys.argv[3],
                  review_reference='review-1', confirm_obsolete=True)
"""
    import sys
    result = subprocess.run([sys.executable, "-c", script, str(tmp_path), RID, digest,
                             "yes" if after_publication else "no"], check=False)
    assert result.returncode == 73
    assert historical.has_retirement(tmp_path, RID) == after_publication
    receipt = retire(tmp_path, digest=digest)
    assert receipt == retire(tmp_path, digest=digest)
    assert contents(directory) == before


def test_historical_project_terminal_receipt_and_send_intents(tmp_path):
    from zog.host_deploy.gateway.generic_pipeline import _operation_id
    directory, state = store_state(tmp_path, request(), (
        ("admission", "admitted"), ("dispatch", "prepared")))
    binding, binding_sha = ledger._detached_json({
        "schema": 4, "request_id": RID, "workspace_id": WORKSPACE,
        "source": {"repository": "zog144/image-build"},
        "lane": "test", "target": {"instance_id": "fixture"},
        "monthly_pin_identity": "fixture-pin", "task": {"lane": "test"},
        "task_catalogue_identity": "sha256:" + "f" * 64,
    }, "binding")
    save(directory / "dispatch.json", {"schema": 1, "request_id": RID,
         "request_sha256": state["request_sha256"], "binding": binding, "binding_sha256": binding_sha,
         "phase": "prepared", "prepared_at": AT})
    steps = []
    pipeline = "5" * 32
    intents = tmp_path / "generic-operation-send-intents"
    for name, operation in (("capabilities", "capabilities.inspect"),
                            ("snapshot", "recipes.snapshot"), ("submit", "pipeline.submit")):
        operation_id = _operation_id(RID, name)
        remote = {"operation_id": operation_id, "operation": operation, "source": binding["source"]}
        remote_sha = hashlib.sha256(protocol.canonical_bytes(remote)).hexdigest()
        revision = "6" * 40
        reviewed = dict(remote, source=dict(remote["source"], revision=revision))
        result = {"schema": "image-build-remote-result-v1", "operation_id": operation_id,
                  "operation_type": operation, "source_repository": "zog144/image-build",
                  "source_revision": revision, "status": "completed", "uncertainty": False,
                  "terminal_outcome": "completed", "failure": None,
                  "allowed_next_operations": [], "missing_evidence_count": 0,
                  "pipeline_id": pipeline if name == "submit" else None,
                  "source_evidence": {"schema": "host-deploy-project-current-source-v1",
                      "repository": "zog144/image-build", "revision": revision,
                      "request_sha256": hashlib.sha256(protocol.canonical_bytes(reviewed) + b"\n").hexdigest()}}
        if name == "snapshot":
            result["recipe_identity"] = "sha256:" + "7" * 64
            result["artifacts"] = {"recipe_snapshot": result["recipe_identity"]}
        data = protocol.canonical_bytes(result)
        receipt = {"schema": "host-deploy-image-build-receipt-v1",
                   "result_representation": "normalized-summary-v1", "request_id": operation_id,
                   "remote_request_sha256": remote_sha, "result_bytes": len(data),
                   "result_sha256": hashlib.sha256(data).hexdigest(), "result": result}
        step = {"name": name, "ordinal": 0, "operation_id": operation_id, "phase": "completed",
                "request": remote, "request_sha256": remote_sha, "command_id": "command-" + name,
                "result": receipt}
        steps.append(step)
        intention = {"schema": "host-deploy-generic-operation-send-once-v1", "request_id": RID,
                     "operation_id": operation_id, "stage": name, "ordinal": 0,
                     "remote_request_sha256": remote_sha, "binding_sha256": binding_sha,
                     "task_catalogue_sha256": binding["task_catalogue_identity"],
                     **{key: binding[key] for key in ("source", "lane", "target", "monthly_pin_identity", "task")}}
        save(intents / (RID + "--" + operation_id + ".json"), intention)
        save(intents / (RID + "--" + operation_id + ".command.json"),
             {"schema": "host-deploy-generic-original-ssm-command-v1",
              "send_intent_sha256": hashlib.sha256(protocol.canonical_bytes(intention)).hexdigest(),
              "operation_id": operation_id, "command_id": step["command_id"]})
    save(directory / "generic-pipeline.json", {"schema": "host-deploy-generic-pipeline-v1",
         "request_id": RID, "binding_sha256": binding_sha, "phase": "completed",
         "stages": steps, "recipe_identity": "sha256:" + "7" * 64, "pipeline_id": pipeline})
    row = historical.inspect(tmp_path)[0]
    assert row["classification"] == "completed", row
    command = intents / (RID + "--" + steps[-1]["operation_id"] + ".command.json")
    original = command.read_bytes()
    save(command, {"invalid": "substituted"})
    assert historical.inspect(tmp_path)[0]["classification"] == "uncertain"
    command.write_bytes(original)
    before = contents(tmp_path)
    retire(tmp_path)
    for name, data in before.items():
        assert (tmp_path / name).read_bytes() == data
    assert ledger.reconcile_all(tmp_path) == []


def test_transport_identity_conflict_is_not_obsolete(tmp_path):
    directory, _ = store_state(tmp_path, request())
    transport = json.loads((directory / "transport.json").read_text())
    transport["request_id"] = OTHER
    save(directory / "transport.json", transport)
    row = historical.inspect(tmp_path)[0]
    assert row["classification"] == "uncertain"
    assert "SQS transport" in row["reason"]
    with pytest.raises(ValueError, match="uncertain"):
        retire(tmp_path)
