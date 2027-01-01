"""Operator-only retirement; original remote outcome never invented."""
from concurrent.futures import ThreadPoolExecutor
from copy import deepcopy
import hashlib
import json
import subprocess
import threading

import pytest

from zog.host_deploy.gateway import historical as h, ledger, missing_receipt as m
from zog.host_deploy.gateway import image_build_execution as execution
from zog.host_deploy.workspace import save
import test_gateway_historical_reconciliation as hr
import test_gateway_historical_project as hp
from zog.host_deploy.gateway.historical_project import _digest

COMMAND = "12345678-1234-4abc-8def-123456789abc"
OTHER_COMMAND = "87654321-1234-4abc-8def-123456789abc"
RID = hr.RID


@pytest.fixture
def retained(tmp_path, monkeypatch):
    # Reuse the actual PR80 pending Fonts fixture, selecting a synthetic
    # canonical SSM CommandId rather than the older symbolic fixture ID.
    monkeypatch.setattr(hr, "COMMAND", COMMAND)
    monkeypatch.setattr(hp, "COMMAND", COMMAND)
    def observe(directory, value):
        hr._observation(directory, value, command=COMMAND)
    monkeypatch.setattr(hp, "_observation", observe)
    directory, dispatch, _, report, _ = hp.fixture(tmp_path)
    assert report["pipeline"]["status"] == "released"
    assert report["result"]["status"] == "pending"
    return directory, dispatch


def observed(dispatch):
    return {"schema": m.SCHEMA, "request_id": RID, "command_id": COMMAND,
            "target": dispatch["binding"]["target"], "observed_at": hr.LATER,
            "ssm_status": "InvocationDoesNotExist", "ssm_reference": "review/ssm",
            "target_state": "stopped", "target_reference": "review/target",
            "pipeline": {"pipeline_id": hr.PIPELINE, "status": "released",
                         "released": True, "reference": "review/pipeline"}}


def args(root, dispatch, value=None):
    text = json.dumps(observed(dispatch) if value is None else value, indent=2) + "\n"
    return {"command_id": COMMAND, "evidence_sha256": h.inspect(root, RID)[0]["evidence_sha256"],
            "observation_json": text, "observation_sha256": hashlib.sha256(text.encode()).hexdigest(),
            "review_reference": "owner-review", "reason": "Old compiler stopped; original SSM receipt unavailable.",
            "confirm_unknown": True}


def test_exact_historical_case_cli_preserves_bytes_and_blocks_replay(tmp_path, retained):
    directory, dispatch = retained
    before = hr.contents(directory)
    kw = args(tmp_path, dispatch)
    with pytest.raises(ValueError, match="no retirement"):
        hr.retire(tmp_path)
    # Unrelated missing command is never selected for retirement.
    other, _ = hr.store_state(tmp_path, hr.request(hr.OTHER, historical_form=False))
    evidence_file = tmp_path / "review.json"
    evidence_file.write_text(kw["observation_json"])
    cmd = ["host-deploy-gateway"] + ["--state-directory", str(tmp_path), "dispatch-retire-missing-receipt", RID,
        "--command-id", COMMAND, "--evidence-sha256", kw["evidence_sha256"],
        "--observation-file", str(evidence_file), "--observation-sha256", kw["observation_sha256"],
        "--review-reference", kw["review_reference"], "--reason", kw["reason"],
        "--confirm-unknown-outcome"]
    result = json.loads(subprocess.check_output(cmd, text=True))
    assert result == m.retire(tmp_path, RID, **kw)
    assert result["disposition"] == "remote_outcome_unknown"
    assert result["command_id"] == COMMAND and result["observation_json"] == evidence_file.read_text()
    assert result["binding_sha256"] == dispatch["binding_sha256"]
    assert hr.contents(directory) == before
    assert not (directory / "remote-result.json").exists()
    row = h.inspect(tmp_path, RID)[0]
    assert row["classification"] == "retired_outcome_unknown"
    assert row["states"]["completion"] == "running"
    assert ledger.active_request_ids(tmp_path) == [hr.OTHER]
    assert len(ledger.reconcile_all(tmp_path)) == 1
    assert not h.has_retirement(tmp_path, hr.OTHER)
    assert other.is_dir()
    assert ledger.summary(tmp_path)["retired_requests"] == 1
    assert ledger.summary(tmp_path)["retired_unknown_outcome_requests"] == 1
    with pytest.raises(ledger.LedgerConflict, match="retired"):
        ledger.accept(tmp_path, hr.request(historical_form=False), message_id="new", receive_count=1)
    with pytest.raises(ledger.LedgerConflict, match="retired"):
        execution.submit_prepared(tmp_path, RID, host_factory=lambda _: pytest.fail("remote access"))
    with pytest.raises(ledger.LedgerConflict, match="retired"):
        execution.observe_submitted(tmp_path, RID, host_factory=lambda _: pytest.fail("remote access"))
    with pytest.raises(ValueError, match="another review"):
        h.retire(tmp_path, RID, evidence_sha256=kw["evidence_sha256"],
                 review_reference=kw["review_reference"], confirm_obsolete=True)
    assert json.loads(subprocess.check_output(cmd, text=True)) == result


@pytest.mark.parametrize("mutation", [
    "request", "command", "argument_command", "target", "account", "region",
    "status", "target_state", "pipeline", "pipeline_missing", "pipeline_pending",
    "time_before", "time_future", "digest", "snapshot", "confirmation", "reason",
])
def test_refusals(tmp_path, retained, mutation):
    directory, dispatch = retained
    value = deepcopy(observed(dispatch))
    if mutation == "request":
        value["request_id"] = hr.OTHER
    elif mutation == "command":
        value["command_id"] = OTHER_COMMAND
    elif mutation == "target":
        value["target"]["instance_id"] = "i-" + "b" * 17
    elif mutation == "account":
        value["target"]["account_id"] = "999999999999"
    elif mutation == "region":
        value["target"]["region"] = "us-west-2"
    elif mutation == "status":
        value["ssm_status"] = "AccessDenied"
    elif mutation == "target_state":
        value["target_state"] = "running"
    elif mutation == "pipeline":
        value["pipeline"]["pipeline_id"] = hr.OTHER
    elif mutation == "pipeline_missing":
        value["pipeline"] = None
    elif mutation == "pipeline_pending":
        value["pipeline"]["status"] = "pending"
    elif mutation == "time_before":
        value["observed_at"] = "2025-01-01T00:00:00Z"
    elif mutation == "time_future":
        value["observed_at"] = "2099-01-01T00:00:00Z"
    kw = args(tmp_path, dispatch, value)
    if mutation == "argument_command":
        kw["command_id"] = OTHER_COMMAND
    elif mutation == "digest":
        kw["observation_sha256"] = "0" * 64
    elif mutation == "snapshot":
        kw["evidence_sha256"] = "0" * 64
    elif mutation == "confirmation":
        kw["confirm_unknown"] = False
    elif mutation == "reason":
        kw["reason"] = ""
    before = hr.contents(directory)
    with pytest.raises(ValueError):
        m.retire(tmp_path, RID, **kw)
    assert not h.has_retirement(tmp_path, RID)
    assert hr.contents(directory) == before


@pytest.mark.parametrize("change", ["claim", "inspection", "remote-result", "state", "extra"])
def test_conflicting_retained_evidence_refused_even_with_fresh_digest(tmp_path, retained, change):
    directory, dispatch = retained
    if change == "claim":
        path = directory / "original-ssm-receipt-claim.json"
        value = json.loads(path.read_text())
        value["claim_sha256"] = "0" * 64
        save(path, value)
    elif change == "inspection":
        (directory / "project-inspection-0001.done.json").unlink()
    elif change == "remote-result":
        save(directory / "remote-result.json", {"status": "completed"})
    elif change == "state":
        path = directory / "state.json"
        value = json.loads(path.read_text())
        value["states"]["completion"] = "completed"
        save(path, value)
    else:
        save(directory / "unrecognized.json", {})
    with pytest.raises(ValueError):
        m.retire(tmp_path, RID, **args(tmp_path, dispatch))
    assert not h.has_retirement(tmp_path, RID)


def test_replay_conflict_and_changed_retained_evidence(tmp_path, retained):
    directory, dispatch = retained
    kw = args(tmp_path, dispatch)
    original = m.retire(tmp_path, RID, **kw)
    assert original == m.retire(tmp_path, RID, **kw)
    with pytest.raises(ValueError, match="another decision"):
        m.retire(tmp_path, RID, **dict(kw, reason="different decision"))
    path = directory / "transport.json"
    path.write_bytes(path.read_bytes() + b"\n")
    with pytest.raises(ValueError, match="evidence differs"):
        ledger.active_request_ids(tmp_path)
    with pytest.raises(ledger.LedgerConflict, match="retired"):
        ledger.load_request(tmp_path, RID)


@pytest.mark.parametrize("published", [False, True])
def test_interrupted_publication(tmp_path, retained, monkeypatch, published):
    directory, dispatch = retained
    before = hr.contents(directory)
    kw = args(tmp_path, dispatch)
    def interrupted(path, receipt):
        if published:
            save(path, receipt)
        else:
            (path.parent / ("." + path.name + "-interrupted")).write_text("staging")
        raise OSError("interrupted")
    with monkeypatch.context() as patch:
        patch.setattr(h, "save", interrupted)
        with pytest.raises(OSError, match="interrupted"):
            m.retire(tmp_path, RID, **kw)
    assert h.has_retirement(tmp_path, RID) is published
    first = m.retire(tmp_path, RID, **kw)
    assert m.retire(tmp_path, RID, **kw) == first
    assert hr.contents(directory) == before


def test_concurrent_resolution_is_serialized(tmp_path, retained, monkeypatch):
    directory, dispatch = retained
    kw = args(tmp_path, dispatch)
    entered, proceed = threading.Event(), threading.Event()
    def paused(path, receipt):
        entered.set()
        assert proceed.wait(10)
        save(path, receipt)
    monkeypatch.setattr(h, "save", paused)
    with ThreadPoolExecutor(2) as pool:
        first = pool.submit(m.retire, tmp_path, RID, **kw)
        assert entered.wait(10)
        try:
            competing = pool.submit(m.retire, tmp_path, RID, **dict(kw, reason="different"))
            with pytest.raises(RuntimeError, match="another gateway dispatcher"):
                competing.result(timeout=10)
        finally:
            proceed.set()
        result = first.result(timeout=10)
    assert result == m.retire(tmp_path, RID, **kw)
    with pytest.raises(ValueError, match="another decision"):
        m.retire(tmp_path, RID, **dict(kw, reason="different"))


def ordinary(root, rid, command):
    source = {"repository": "zog144/image-build", "revision": hr.REV}
    value = hr.request(rid, historical_form=False)
    value.pop("source")
    value.update(operation="build.resume", parameters={"lane": "test", "pipeline_id": hr.PIPELINE})
    directory, state = hr.store_state(root, value, (
        ("admission", "admitted"), ("dispatch", "prepared"), ("dispatch", "submitted"),
        ("completion", "pending"), ("completion", "running")))
    remote = {"schema": "image-build-remote-operation-v1", "operation_id": rid,
              "operation": "pipeline.resume", "source": source,
              "arguments": {"pipeline_id": hr.PIPELINE}}
    project = root / "ordinary"
    request_path = project / "gateway-requests" / rid / "request.json"
    binding = {"schema": 1, "kind": remote["schema"], "request_id": rid,
               "workspace_id": hr.WORKSPACE, "lane": "test", "target": hp.TARGET,
               "source": source, "monthly_pin_repository_path": "project/pins/pin.py",
               "monthly_pin_identity": "sha256:" + "f" * 64, "observed_state_dir": None,
               "project_root": str(project), "source_root": str(project / "source"),
               "remote_request_path": str(request_path),
               "remote_result_path": str(request_path.with_name("result.json")),
               "argv": ["python", str(request_path)], "remote_request": remote,
               "remote_request_sha256": _digest(remote)}
    dispatch = {"schema": 1, "request_id": rid, "request_sha256": state["request_sha256"],
                "binding": binding, "binding_sha256": _digest(binding),
                "phase": "submitted", "prepared_at": hr.AT, "attempt_started_at": hr.AT,
                "submitted_at": hr.AT, "command_id": command}
    save(directory / "dispatch.json", dispatch)
    hr._observation(directory, {"status": "InvocationDoesNotExist"}, rid=rid, command=command)
    return directory, dispatch


def test_ordinary_direct_missing_receipt_only_selected_request_is_retired(tmp_path):
    directory, dispatch = ordinary(tmp_path, RID, COMMAND)
    other, _ = ordinary(tmp_path, hr.OTHER, OTHER_COMMAND)
    before, other_before = hr.contents(directory), hr.contents(other)
    receipt = m.retire(tmp_path, RID, **args(tmp_path, dispatch))
    assert receipt["disposition"] == m.DISPOSITION
    assert ledger.active_request_ids(tmp_path) == [hr.OTHER]
    assert hr.contents(directory) == before and hr.contents(other) == other_before
    assert not h.has_retirement(tmp_path, hr.OTHER)
    with pytest.raises(ledger.LedgerConflict, match="retired"):
        ledger.prepare_dispatch(tmp_path, RID, dispatch["binding"])


@pytest.mark.parametrize("status", ["Success", "Failed", "Cancelled", "TimedOut"])
def test_ordinary_terminal_receipt_not_suppressed(tmp_path, status):
    directory, dispatch = ordinary(tmp_path, RID, COMMAND)
    hr._observation(directory, {"status": status}, command=COMMAND)
    with pytest.raises(ValueError, match="nonterminal"):
        m.retire(tmp_path, RID, **args(tmp_path, dispatch))
    assert not h.has_retirement(tmp_path, RID)


def test_tampered_unknown_retirement_refuses_startup(tmp_path, retained):
    _, dispatch = retained
    result = m.retire(tmp_path, RID, **args(tmp_path, dispatch))
    result["command_id"] = OTHER_COMMAND
    save(h.retirement_path(tmp_path, RID), result)
    with pytest.raises(ValueError, match="CommandId"):
        ledger.reconcile_all(tmp_path)
    with pytest.raises(ledger.LedgerConflict, match="retired"):
        execution.submit_prepared(tmp_path, RID, host_factory=lambda _: pytest.fail("remote access"))
