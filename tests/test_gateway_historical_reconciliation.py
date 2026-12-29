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
    result, digest = ledger._detached_json({"schema": "host-deploy-direct-ssm-observation-v1",
                                           "command_id": "command-1", "status": "Failed"}, "result")
    save(directory / "remote-result.json", {"schema": 1, "request_id": RID, "command_id": "command-1",
         "result": result, "result_sha256": digest, "completion": "failed", "recorded_at": AT})
    save(directory / "dispatch-observation.json", {"schema": 1, "request_id": RID,
         "command_id": "command-1", "observed_at": AT, "observation": result})
    before = contents(directory)
    assert historical.inspect(tmp_path)[0]["classification"] == "completed"
    receipt = retire(tmp_path)
    assert retire(tmp_path) == receipt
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
    observation_path = directory / "dispatch-observation.json"
    save(observation_path, {"schema": 1, "request_id": RID,
         "command_id": steps[-1]["command_id"], "observed_at": AT,
         "observation": {"status": "Success"}})
    assert historical.inspect(tmp_path)[0]["classification"] == "uncertain"
    with pytest.raises(ValueError, match="uncertain"):
        retire(tmp_path)
    assert not historical.has_retirement(tmp_path, RID)
    observation_path.unlink()  # disposable fixture only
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


LATER = "2026-01-01T00:01:00Z"
REV = "6" * 40
PIPELINE = "5" * 32
COMMAND = "original-command"


def _terminal_fixture(root, *, completion="failed", project=False, running=False):
    # Sanitized native shape: an old schema-1 request lacking source.
    value = request()
    value["parameters"]["task"] = "xcb-support-image-v1"
    directory, state = store_state(root, value, (
        ("admission", "admitted"), ("dispatch", "prepared"), ("dispatch", "submitted"),
        ("completion", "pending"), ("completion", "running" if running else completion)))
    binding = {"request_id": RID, "workspace_id": WORKSPACE}
    if project:
        remote = {"schema": "image-build-remote-operation-v1", "operation_id": RID,
                  "operation": "pipeline.submit", "source": {"repository": "zog144/image-build"}}
        binding.update(schema=4, target={"instance_id": "fixture", "region": "fixture",
                                         "account_id": "fixture"}, project_root="/fixture/project",
                       python_executable="/fixture/python", remote_request=remote,
                       remote_request_sha256=hashlib.sha256(protocol.canonical_bytes(remote)).hexdigest())
    binding, binding_sha = ledger._detached_json(binding, "binding")
    dispatch = {"schema": 1, "request_id": RID, "request_sha256": state["request_sha256"],
                "binding": binding, "binding_sha256": binding_sha, "phase": "submitted",
                "prepared_at": AT, "attempt_started_at": AT, "command_id": COMMAND, "submitted_at": AT}
    save(directory / "dispatch.json", dispatch)
    return directory, dispatch


def _result(directory, value, *, completion="failed", at=AT):
    _, digest = ledger._detached_json(value, "result")
    save(directory / "remote-result.json", {"schema": 1, "request_id": RID, "command_id": COMMAND,
         "result": value, "result_sha256": digest, "completion": completion, "recorded_at": at})


def _observation(directory, value, *, rid=RID, command=COMMAND, at=AT):
    save(directory / "dispatch-observation.json", {"schema": 1, "request_id": rid,
         "command_id": command, "observed_at": at, "observation": value})


def _assert_blocked(root, directory):
    before = contents(directory)
    assert historical.inspect(root)[0]["classification"] == "uncertain"
    with pytest.raises(ValueError, match="uncertain"):
        retire(root)
    assert not historical.has_retirement(root, RID)
    assert contents(directory) == before
    with pytest.raises(ledger.LedgerConflict, match="historical-inspect"):
        ledger.reconcile_all(root)
    assert contents(directory) == before


@pytest.mark.parametrize("rid, command, value", [
    (OTHER, "unrelated-command", {"status": "InProgress"}),
    (RID, "unrelated-command", {"status": "Failed"}),
    (RID, COMMAND, {"schema": "host-deploy-direct-ssm-observation-v1",
                    "command_id": "unrelated-command", "status": "Failed"}),
    (RID, COMMAND, {"status": "InProgress"}),
    (RID, COMMAND, {"status": "Failed", "response_code": "not-an-integer"}),
    (RID, COMMAND, {"status": "TimedOut"}),
])
def test_terminal_dispatch_observation_conflict_refused(tmp_path, rid, command, value):
    directory, _ = _terminal_fixture(tmp_path)
    _result(directory, {"status": "Failed"})
    _observation(directory, value, rid=rid, command=command)
    _assert_blocked(tmp_path, directory)


def test_earlier_pending_ssm_observation_superseded_by_bound_later_result(tmp_path):
    directory, _ = _terminal_fixture(tmp_path)
    _observation(directory, {"status": "InProgress"})
    _result(directory, {"status": "Failed"}, at=LATER)
    before = contents(directory)
    assert historical.inspect(tmp_path)[0]["classification"] == "completed"
    first = retire(tmp_path)
    assert retire(tmp_path) == first
    assert contents(directory) == before
    assert ledger.reconcile_all(tmp_path) == []


def _project_latest(*, status="pending", uncertainty=True, inspection="old-inspection",
                    evidence_sha="8" * 64):
    return {"schema": "host-deploy-direct-ssm-observation-v1", "command_id": COMMAND,
            "inspection_command_id": inspection, "compiler_instance_id": "fixture",
            "status": "reconciled-project",
            "producer": {"request_id": RID, "source_revision": REV, "pipeline_id": PIPELINE,
                         "status": status, "uncertainty": uncertainty, "evidence_sha256": evidence_sha}}


def test_same_identity_pending_project_observation_is_not_terminal(tmp_path):
    directory, _ = _terminal_fixture(tmp_path, project=True)
    _result(directory, {"status": "Failed"})
    _observation(directory, _project_latest())
    _assert_blocked(tmp_path, directory)


def test_actual_pending_project_without_result_remains_active(tmp_path):
    directory, _ = _terminal_fixture(tmp_path, project=True, running=True)
    _observation(directory, _project_latest())
    before = contents(directory)
    assert historical.inspect(tmp_path)[0]["classification"] in {"active", "uncertain"}
    with pytest.raises(ValueError, match="no retirement"):
        retire(tmp_path)
    assert not historical.has_retirement(tmp_path, RID)
    assert contents(directory) == before
    with pytest.raises(ledger.LedgerConflict, match="historical-inspect"):
        ledger.reconcile_all(tmp_path)


def _legacy_failed_receipt(dispatch):
    return {"schema": "host-deploy-image-build-receipt-v1", "request_id": RID,
            "remote_request_sha256": dispatch["binding"]["remote_request_sha256"],
            "result_sha256": "c" * 64, "result_bytes": 512,
            "result": {"status": "failed", "pipeline_id": PIPELINE, "source_revision": REV,
                       "recipe_identity": None, "selected_generation": None, "terminal_outcome": "failed",
                       "failure": {"type": "fixture", "reason": "fixture failure"},
                       "allowed_next_operations": [], "uncertainty": False, "attempt_ids": [],
                       "reconciliation_required": False}}


def test_completed_ssm_call_with_legacy_failed_build_preserved(tmp_path):
    directory, dispatch = _terminal_fixture(tmp_path, completion="completed", project=True)
    _result(directory, _legacy_failed_receipt(dispatch), completion="completed")
    _observation(directory, {"schema": "host-deploy-direct-ssm-observation-v1",
                            "command_id": COMMAND, "status": "Success"})
    before = contents(directory)
    assert historical.inspect(tmp_path)[0]["classification"] == "completed"
    first = retire(tmp_path)
    assert first == retire(tmp_path)
    assert contents(directory) == before
    assert ledger.reconcile_all(tmp_path) == []


def _early_request_error_fixture(root):
    # PR51's direct Project-current sender used the eight-field projection
    # and hashed the *full* Image-build d78dfb74 request-error constructor.
    # All values are synthetic; no native evidence or paths are included.
    directory, state = store_state(root, request(), (
        ("admission", "admitted"), ("dispatch", "prepared"), ("dispatch", "submitted"),
        ("completion", "pending"), ("completion", "completed")))
    remote = {
        "schema": "image-build-remote-operation-v1", "operation_id": RID,
        "operation": "pipeline.submit", "source": {"repository": "zog144/image-build"},
        "arguments": {"mode": "image",
                      "targets": ["libpng-final", "freetype-final", "fontconfig-final"]},
    }
    binding = {"schema": 4, "request_id": RID, "workspace_id": WORKSPACE,
               "target": {"instance_id": "fixture", "region": "fixture", "account_id": "fixture"},
               "project_root": "/fixture/project", "python_executable": "/fixture/python",
               "remote_request": remote,
               "remote_request_sha256": hashlib.sha256(protocol.canonical_bytes(remote)).hexdigest()}
    binding, binding_sha = ledger._detached_json(binding, "binding")
    dispatch = {"schema": 1, "request_id": RID, "request_sha256": state["request_sha256"],
                "binding": binding, "binding_sha256": binding_sha, "phase": "submitted",
                "prepared_at": AT, "attempt_started_at": AT, "command_id": COMMAND, "submitted_at": AT}
    save(directory / "dispatch.json", dispatch)
    _observation(directory, {"schema": "host-deploy-direct-ssm-observation-v1",
                             "command_id": COMMAND, "status": "Success"})
    full = {
        "schema": "image-build-remote-result-v1", "operation_id": RID,
        "operation_type": "pipeline.submit", "source_repository": "zog144/image-build",
        "source_revision": "d78dfb74b8ce51f6160877edeb01343bd00759be",
        "recipe_identity": None, "pipeline_id": None, "attempt_ids": [],
        "selected_generation": None, "package": None, "stage": None, "phase": None,
        "status": "failed", "terminal_outcome": "request-error",
        "failure": {"type": "ImageBuildError", "reason": "synthetic request error"},
        "controller_jobs": [], "log_locators": [], "artifacts": {}, "provenance": {},
        "uncertainty": False, "missing_evidence": [], "allowed_next_operations": [],
        "predecessor": None,
    }
    # Reproduce the reported full-result length with a synthetic reason.
    size = len(json.dumps(full, sort_keys=True, separators=(",", ":")).encode())
    full["failure"]["reason"] += "x" * (729 - size)
    return directory, dispatch, full


def _early_request_error_receipt(dispatch, full):
    # The historical sender's raw measurement and projection are distinct.
    raw = json.dumps(full, sort_keys=True, separators=(",", ":")).encode()
    return {"schema": "host-deploy-image-build-receipt-v1", "request_id": RID,
            "remote_request_sha256": dispatch["binding"]["remote_request_sha256"],
            "result_sha256": hashlib.sha256(raw).hexdigest(), "result_bytes": len(raw),
            "result": {key: full[key] for key in (
                "status", "pipeline_id", "source_revision", "recipe_identity",
                "selected_generation", "terminal_outcome", "failure", "allowed_next_operations")}}


def test_early_request_error_requires_full_original_digest(tmp_path):
    directory, dispatch, full = _early_request_error_fixture(tmp_path)
    receipt = _early_request_error_receipt(dispatch, full)
    assert receipt["result_bytes"] == 729
    assert len(json.dumps(receipt["result"], sort_keys=True, separators=(",", ":")).encode()) != 729
    _result(directory, receipt, completion="completed")
    before = contents(directory)
    assert historical._retained_producer_receipt(receipt, dispatch, "completed") == {
        "request_id": RID, "source_revision": full["source_revision"],
        "pipeline_id": None, "status": "failed", "uncertainty": False}
    row = historical.inspect(tmp_path, RID)[0]
    assert row["classification"] == "completed"
    assert "external confirmation required" in row["reason"]
    assert contents(directory) == before
    assert not historical.has_retirement(tmp_path, RID)
    # Only the established explicit, digest-bound retirement path can exclude it.
    first = retire(tmp_path)
    assert first == retire(tmp_path)
    assert contents(directory) == before
    assert ledger.reconcile_all(tmp_path) == []


@pytest.mark.parametrize("changed", [
    {"uncertainty": True}, {"attempt_ids": ["unresolved-attempt"]},
    {"missing_evidence": [{"kind": "pipeline-record"}]},
    {"controller_jobs": ["unresolved-job"]}, {"reconciliation_required": True},
    {"predecessor": OTHER}, {"operation_id": OTHER},
    {"source_revision": "a" * 40}, {"status": "released"},
    {"pipeline_id": "a" * 32}, {"terminal_outcome": "success"},
    {"failure": {"type": "ImageBuildError", "reason": ""}},
])
def test_early_request_error_refuses_other_full_results(tmp_path, changed):
    directory, dispatch, full = _early_request_error_fixture(tmp_path)
    full.update(changed)
    _result(directory, _early_request_error_receipt(dispatch, full), completion="completed")
    _assert_blocked(tmp_path, directory)


@pytest.mark.parametrize("mutation", ["digest", "size", "summary", "missing", "surplus", "request", "binding"])
def test_early_request_error_refuses_changed_receipt(tmp_path, mutation):
    directory, dispatch, full = _early_request_error_fixture(tmp_path)
    receipt = _early_request_error_receipt(dispatch, full)
    if mutation == "digest":
        receipt["result_sha256"] = "0" * 64
    elif mutation == "size":
        receipt["result_bytes"] += 1
    elif mutation == "summary":
        receipt["result"]["failure"]["reason"] += "changed"
    elif mutation == "missing":
        del receipt["result"]["failure"]
    elif mutation == "surplus":
        receipt["result"]["uncertainty"] = False
    elif mutation == "request":
        receipt["request_id"] = OTHER
    else:
        receipt["remote_request_sha256"] = "0" * 64
    _result(directory, receipt, completion="completed")
    _assert_blocked(tmp_path, directory)


def test_early_request_error_refuses_other_bound_request_template(tmp_path):
    directory, dispatch, full = _early_request_error_fixture(tmp_path)
    binding = dispatch["binding"]
    remote = binding["remote_request"]
    remote["arguments"]["targets"] = ["other-final"]
    binding["remote_request_sha256"] = hashlib.sha256(protocol.canonical_bytes(remote)).hexdigest()
    binding, digest = ledger._detached_json(binding, "changed binding")
    dispatch.update(binding=binding, binding_sha256=digest)
    save(directory / "dispatch.json", dispatch)
    _result(directory, _early_request_error_receipt(dispatch, full), completion="completed")
    _assert_blocked(tmp_path, directory)


def test_early_request_error_refuses_conflicting_frozen_template_digest(tmp_path):
    directory, dispatch, full = _early_request_error_fixture(tmp_path)
    binding = dispatch["binding"]
    authentic_digest = hashlib.sha256(protocol.canonical_bytes(binding["remote_request"])).hexdigest()
    assert binding["remote_request_sha256"] == authentic_digest
    # Preserve the exact original template and raw result. Reseal both
    # containing envelopes normally around the same contradictory claim.
    binding["remote_request_sha256"] = "0" * 64
    assert binding["remote_request_sha256"] != authentic_digest
    binding, digest = ledger._detached_json(binding, "contradictory binding")
    dispatch.update(binding=binding, binding_sha256=digest)
    save(directory / "dispatch.json", dispatch)
    receipt = _early_request_error_receipt(dispatch, full)
    assert receipt["remote_request_sha256"] == binding["remote_request_sha256"]
    raw = json.dumps(full, sort_keys=True, separators=(",", ":")).encode()
    assert receipt["result_bytes"] == len(raw) == 729
    assert receipt["result_sha256"] == hashlib.sha256(raw).hexdigest()
    _result(directory, receipt, completion="completed")
    _assert_blocked(tmp_path, directory)


@pytest.mark.parametrize("status", [None, "InProgress", "Failed"])
def test_early_request_error_requires_original_success_observation(tmp_path, status):
    directory, dispatch, full = _early_request_error_fixture(tmp_path)
    _result(directory, _early_request_error_receipt(dispatch, full), completion="completed")
    if status is None:
        (directory / "dispatch-observation.json").unlink()
    else:
        _observation(directory, {"schema": "host-deploy-direct-ssm-observation-v1",
                                 "command_id": COMMAND, "status": status})
    _assert_blocked(tmp_path, directory)


def _legacy_claim(dispatch, *, pipeline=PIPELINE):
    return {"schema": "host-deploy-project-current-legacy-receipt-v1", "request_id": RID,
            "command_id": COMMAND, "compiler_instance_id": "fixture",
            "remote_request_sha256": dispatch["binding"]["remote_request_sha256"],
            "source_repository": "zog144/image-build", "source_revision": REV,
            "pipeline_id": pipeline, "producer_status": "pending",
            "result_sha256": "c" * 64, "result_bytes": 512, "receipt_sha256": "b" * 64,
            "declared_result_sha256": "c" * 64, "declared_result_bytes": 512,
            "compilation_authorized": False, "raw_result_digest_verified": False,
            "selected_project_observation_required": True,
            "producer": {"request_id": RID, "source_revision": REV, "pipeline_id": pipeline,
                         "status": "pending", "uncertainty": True}}


def _claim(directory, dispatch, value):
    _, digest = ledger._detached_json(value, "claim")
    save(directory / "original-ssm-receipt-claim.json", {"schema": 1, "request_id": RID,
         "command_id": COMMAND, "binding_sha256": dispatch["binding_sha256"],
         "claim_sha256": digest, "claim": value})


def _readback(*, pipeline=PIPELINE, inspection="new-inspection"):
    evidence = {"request_sha256": "a" * 64, "pipeline_sha256": "b" * 64,
                "result_sha256": "c" * 64, "attempt_statuses": {}}
    evidence["evidence_sha256"] = hashlib.sha256(protocol.canonical_bytes(evidence)).hexdigest()
    return {"schema": "host-deploy-project-current-observation-v1",
            "command_id": COMMAND, "inspection_command_id": inspection, "compiler_instance_id": "fixture",
            "project_root": "/fixture/project", "project_owner_uid": 24201, "source_revision": REV,
            "pipeline_id": pipeline, "pipeline_status": "pending", "attempt_ids": [],
            "producer_status": "failed", "terminal_outcome": "failed", "terminal_confirmed": True,
            "evidence": evidence}


@pytest.mark.parametrize("latest", ["typed-pending", "project-pending", "project-terminal"])
def test_consistent_original_claim_and_later_terminal_readback(tmp_path, latest):
    directory, dispatch = _terminal_fixture(tmp_path, project=True)
    claim = _legacy_claim(dispatch)
    _claim(directory, dispatch, claim)
    result = _readback()
    _result(directory, result, at=LATER)
    if latest == "typed-pending":
        old = dict(claim)
        old.pop("receipt_sha256")
        _observation(directory, old)
    elif latest == "project-pending":
        _observation(directory, _project_latest())
    else:
        _observation(directory, _project_latest(status="failed", uncertainty=False,
            inspection="new-inspection", evidence_sha=result["evidence"]["evidence_sha256"]), at=LATER)
    before = contents(directory)
    assert historical.inspect(tmp_path)[0]["classification"] == "completed"
    first = retire(tmp_path)
    assert first == retire(tmp_path)
    assert contents(directory) == before
    assert ledger.reconcile_all(tmp_path) == []


@pytest.mark.parametrize("change", ["foreign_claim", "foreign_pipeline", "unresolved_latest",
                                    "bad_readback_hash", "changed_typed_claim"])
def test_conflicting_project_claim_or_readback_refused(tmp_path, change):
    directory, dispatch = _terminal_fixture(tmp_path, project=True)
    claim = _legacy_claim(dispatch)
    result = _readback()
    actual_latest = _project_latest(status="failed", uncertainty=False, inspection="new-inspection",
                                   evidence_sha=result["evidence"]["evidence_sha256"])
    if change == "foreign_claim":
        claim["compiler_instance_id"] = "foreign"
    elif change == "foreign_pipeline":
        claim = _legacy_claim(dispatch, pipeline=OTHER)
    elif change == "unresolved_latest":
        actual_latest = _project_latest()
    elif change == "bad_readback_hash":
        result["evidence"]["result_sha256"] = "d" * 64
    elif change == "changed_typed_claim":
        actual_latest = dict(claim, result_bytes=513, declared_result_bytes=513)
    _claim(directory, dispatch, claim)
    _result(directory, result, at=LATER)
    _observation(directory, actual_latest, at=LATER)
    _assert_blocked(tmp_path, directory)


def test_exact_lock_only_disposition_is_not_a_request(tmp_path):
    directory = tmp_path / "requests" / RID
    directory.mkdir(parents=True)
    lock = directory / "request.lock"
    lock.touch()
    status = lock.stat()
    row = historical.inspect(tmp_path)[0]
    assert row["classification"] == "lock_only_candidate"
    assert row["schema"] == "lock-only"
    assert row["evidence"][0]["path"] == "request.lock"
    assert "states" not in row
    with pytest.raises(ledger.LedgerConflict, match="historical-inspect"):
        ledger.reconcile_all(tmp_path)
    first = retire(tmp_path)
    assert first["disposition"] == "lock_only_non_request"
    assert first["prior_classification"] == "lock_only_candidate"
    assert first == retire(tmp_path)
    assert list(directory.iterdir()) == [lock]
    assert lock.stat().st_ino == status.st_ino and lock.read_bytes() == b""
    assert ledger.reconcile_all(tmp_path) == []
    with pytest.raises(ledger.LedgerConflict, match="retired"):
        ledger.accept(tmp_path, request(historical_form=False), message_id="duplicate", receive_count=1)
    assert not (directory / "state.json").exists()
    lock.unlink()  # disposable fixture: missing retired evidence must fail closed
    with pytest.raises(ValueError, match="evidence differs"):
        ledger.reconcile_all(tmp_path)


@pytest.mark.parametrize("extra", ["none", "bytes", "unexpected", "intent", "reservation", "corrupt_state"])
def test_not_proved_lock_only_is_refused(tmp_path, extra):
    directory = tmp_path / "requests" / RID
    directory.mkdir(parents=True)
    lock = directory / "request.lock"
    if extra != "none":
        lock.touch()
    if extra == "bytes":
        lock.write_text("not empty")
    elif extra == "unexpected":
        (directory / "unknown.json").write_text("{}")
    elif extra == "intent":
        save(tmp_path / "generic-operation-send-intents" / (RID + "--" + OTHER + ".json"), {"intent": True})
    elif extra == "reservation":
        save(tmp_path / "graphical-stage-once" / "old--graphics-fonts-image-v1.json",
             {"request_id": RID})
    elif extra == "corrupt_state":
        save(directory / "state.json", {"invalid": True})
    before = contents(directory)
    row = historical.inspect(tmp_path)[0]
    assert row["classification"] == "uncertain"
    with pytest.raises(ValueError):
        retire(tmp_path)
    assert not historical.has_retirement(tmp_path, RID)
    assert contents(directory) == before
    if extra == "none":
        assert not lock.exists()


def test_lock_only_disposition_installed_cli(tmp_path):
    directory = tmp_path / "requests" / RID
    directory.mkdir(parents=True)
    (directory / "request.lock").touch()
    command = ["host-deploy-gateway", "--state-directory", str(tmp_path)]
    row = json.loads(subprocess.check_output(command + ["historical-inspect", RID], text=True))[0]
    assert row["classification"] == "lock_only_candidate"
    args = command + ["historical-retire", RID, "--evidence-sha256", row["evidence_sha256"],
                      "--review-reference", "fixture-review", "--confirm-obsolete"]
    receipt = json.loads(subprocess.check_output(args, text=True))
    assert receipt["disposition"] == "lock_only_non_request"
    assert receipt == json.loads(subprocess.check_output(args, text=True))
    assert json.loads(subprocess.check_output(command + ["reconcile"], text=True)) == {"requests": 0}
    assert [path.name for path in directory.iterdir()] == ["request.lock"]


def _inspection_triplet(directory, dispatch, number, command_id, *, done=True):
    binding = dispatch["binding"]
    op = format(number, "032x")
    prefix = f"project-inspection-{number:04d}"
    intent = {"schema": "host-deploy-protected-project-observation-intent-v1",
              "request_id": RID, "original_command_id": COMMAND, "target": binding["target"],
              "project_root": binding["project_root"], "python_executable": binding["python_executable"],
              "pipeline_id": PIPELINE, "frozen_binding_sha256": dispatch["binding_sha256"],
              "script_sha256": "d" * 64, "timeout_seconds": 120, "inspection_operation_id": op}
    command = {"schema": "host-deploy-protected-project-observation-command-v1",
               "inspection_operation_id": op, "command_id": command_id}
    save(directory / (prefix + ".intent.json"), intent)
    save(directory / (prefix + ".command.json"), command)
    if done:
        save(directory / (prefix + ".done.json"), {
            "schema": "host-deploy-protected-project-observation-finished-v1",
            "inspection_operation_id": op, "command_id": command_id, "status": "Success"})


@pytest.mark.parametrize("complete", [True, False])
def test_protected_inspection_triplets_match_actual_readback(tmp_path, complete):
    directory, dispatch = _terminal_fixture(tmp_path, project=True)
    _claim(directory, dispatch, _legacy_claim(dispatch))
    _observation(directory, _project_latest())
    _result(directory, _readback(), at=LATER)
    _inspection_triplet(directory, dispatch, 1, "old-inspection")
    _inspection_triplet(directory, dispatch, 2, "new-inspection", done=complete)
    if not complete:
        _assert_blocked(tmp_path, directory)
        return
    before = contents(directory)
    assert historical.inspect(tmp_path)[0]["classification"] == "completed"
    first = retire(tmp_path)
    assert first == retire(tmp_path)
    assert contents(directory) == before
    assert ledger.reconcile_all(tmp_path) == []


@pytest.mark.parametrize("conflicting", [False, True])
def test_normalized_original_project_receipt_claim_reconciled(tmp_path, conflicting):
    directory, dispatch = _terminal_fixture(tmp_path, project=True)
    remote = dispatch["binding"]["remote_request"]
    reviewed = dict(remote, source=dict(remote["source"], revision=REV))
    result = {"schema": "image-build-remote-result-v1", "operation_id": RID,
              "operation_type": "pipeline.submit", "source_repository": "zog144/image-build",
              "source_revision": REV, "pipeline_id": None, "status": "failed",
              "terminal_outcome": "request-error", "failure": {"type": "fixture", "reason": "fixture"},
              "uncertainty": False, "allowed_next_operations": [], "missing_evidence_count": 0,
              "reconciliation_required": False, "source_evidence": {
                  "schema": "host-deploy-project-current-source-v1", "repository": "zog144/image-build",
                  "revision": REV, "request_sha256": hashlib.sha256(protocol.canonical_bytes(reviewed) + b"\n").hexdigest()}}
    data = protocol.canonical_bytes(result)
    receipt = {"schema": "host-deploy-image-build-receipt-v1", "request_id": RID,
               "remote_request_sha256": dispatch["binding"]["remote_request_sha256"],
               "result_sha256": hashlib.sha256(data).hexdigest(), "result_bytes": len(data),
               "result_representation": "normalized-summary-v1", "result": result}
    _, receipt_sha = ledger._detached_json(receipt, "receipt")
    claim = {"schema": "host-deploy-project-current-normalized-receipt-v1", "request_id": RID,
             "command_id": COMMAND, "compiler_instance_id": "fixture",
             "remote_request_sha256": dispatch["binding"]["remote_request_sha256"],
             "source_repository": "zog144/image-build", "source_revision": REV,
             "pipeline_id": None, "producer_status": "failed", "result_sha256": receipt["result_sha256"],
             "result_bytes": receipt["result_bytes"], "receipt_sha256": "d" * 64 if conflicting else receipt_sha,
             "raw_result_digest_verified": True, "selected_project_observation_required": True,
             "producer": {"request_id": RID, "source_revision": REV, "pipeline_id": None,
                          "status": "failed", "uncertainty": False}}
    _result(directory, receipt)
    _claim(directory, dispatch, claim)
    _observation(directory, claim)
    if conflicting:
        _assert_blocked(tmp_path, directory)
        return
    before = contents(directory)
    assert historical.inspect(tmp_path)[0]["classification"] == "completed"
    first = retire(tmp_path)
    assert first == retire(tmp_path)
    assert contents(directory) == before
    assert ledger.reconcile_all(tmp_path) == []
