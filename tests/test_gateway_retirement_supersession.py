"""Prior verified PR80 retirement; one later PR64 observation replaces its body."""
from concurrent.futures import ThreadPoolExecutor
from copy import deepcopy
from hashlib import sha256
import json
import subprocess
import threading

import pytest

from zog.host_deploy.gateway import historical as h, historical_project as project, ledger
from zog.host_deploy.gateway import retirement_supersession as s, missing_receipt as m
from zog.host_deploy.gateway import image_build_execution as execution
from zog.host_deploy.workspace import save
import test_gateway_historical_reconciliation as hr
import test_gateway_historical_project as hp
import test_gateway_missing_receipt as mr

RID, COMMAND = mr.RID, mr.COMMAND
RETIRED = "2026-01-02T00:00:00Z"
LATER = "2026-01-03T00:00:00.123456Z"
NOW = "2026-01-04T00:00:00Z"


@pytest.fixture
def prior(tmp_path, monkeypatch):
    monkeypatch.setattr(hr, "COMMAND", COMMAND)
    monkeypatch.setattr(hp, "COMMAND", COMMAND)
    monkeypatch.setattr(hp, "_observation",
                        lambda directory, value: hr._observation(directory, value, command=COMMAND))
    monkeypatch.setattr(ledger, "utc_now", lambda: RETIRED)
    directory, dispatch, previous, report, prepared = hp.fixture(tmp_path)
    hp.run(tmp_path, prepared, hp.ReadOnlyAWS(previous, report, prepared))
    row = h.inspect(tmp_path, RID)[0]
    assert row["classification"] == "completed"
    original = hr.retire(tmp_path)
    marker = h.retirement_path(tmp_path, RID).read_bytes()
    assert h.verified_retirement(tmp_path, RID) == original
    # A legacy writer once replaced the observation after retirement. Model
    # these bytes only; do not permit current writer to bypass retirement.
    monkeypatch.setattr(ledger, "utc_now", lambda: NOW)
    value = mr.observed(dispatch)
    value["observed_at"] = NOW
    raw = json.dumps(value)
    kw = dict(command_id=COMMAND, evidence_sha256=row["evidence_sha256"],
              predecessor_marker_sha256=sha256(marker).hexdigest(),
              predecessor_evidence_sha256=row["evidence_sha256"],
              predecessor_manifest=row["evidence"], observation_json=raw,
              observation_sha256=sha256(raw.encode()).hexdigest(),
              reason="Unavailable original invocation; no remote outcome claim.",
              review_reference="review/predecessor-and-current", confirm_unknown=True)
    return directory, dispatch, kw


def change(root, prior, *, status="InvocationDoesNotExist", at=LATER):
    directory, _, kw = prior
    hr._observation(directory, {"status": status}, command=COMMAND, at=at)
    return dict(kw, evidence_sha256=h._snapshot(root, RID)[2])


def cli(root, kw):
    manifest = root / "predecessor.json"
    manifest.write_text(json.dumps(kw["predecessor_manifest"]))
    observation = root / "operator-evidence.json"
    observation.write_text(kw["observation_json"])
    cmd = ["host-deploy-gateway", "--state-directory", str(root),
           "dispatch-supersede-retirement", RID, "--predecessor-manifest-file", str(manifest),
           "--observation-file", str(observation), "--confirm-unknown-outcome"]
    for key in ("command_id", "evidence_sha256", "predecessor_marker_sha256",
                "predecessor_evidence_sha256", "observation_sha256", "review_reference", "reason"):
        cmd.extend(["--" + key.replace("_", "-"), kw[key]])
    return cmd


def test_verified_marker_is_noop(tmp_path, prior):
    _, _, kw = prior
    before = hr.contents(tmp_path)
    assert s.supersede(tmp_path, RID, dry_run=True, **kw) == h.verified_retirement(tmp_path, RID)
    assert s.supersede(tmp_path, RID, **kw) == h.verified_retirement(tmp_path, RID)
    assert not h.supersession_path(tmp_path, RID).exists()
    assert hr.contents(tmp_path) == before


def test_changed_observation_cli_startup_and_no_replay(tmp_path, prior):
    directory, dispatch, _ = prior
    kw = change(tmp_path, prior)
    assert h._observe(tmp_path, RID)["classification"] == "uncertain"
    with pytest.raises(ValueError, match="evidence differs"):
        ledger.reconcile_all(tmp_path)
    cmd = cli(tmp_path, kw)
    before = hr.contents(tmp_path)
    # Fixture clock applies to the Python test; real CLI uses the actual clock.
    # Avoid wall-clock-dependent assertions on an otherwise exact decision.
    preview = json.loads(subprocess.check_output(cmd + ["--dry-run"], text=True))
    assert preview["schema"] == 3 and preview["disposition"] == m.DISPOSITION
    assert hr.contents(tmp_path) == before
    actual = json.loads(subprocess.check_output(cmd, text=True))
    assert actual["disposition"] == m.DISPOSITION
    assert actual["predecessor_manifest"] == kw["predecessor_manifest"]
    assert actual["predecessor_marker_sha256"] == kw["predecessor_marker_sha256"]
    assert actual["command_id"] == COMMAND
    assert actual["binding_sha256"] == dispatch["binding_sha256"]
    assert json.loads(subprocess.check_output(cmd, text=True)) == actual
    assert s.supersede(tmp_path, RID, **kw) == actual
    assert hr.contents(tmp_path) == dict(before, **{
        "retirement-supersessions/" + RID + ".json": h.supersession_path(tmp_path, RID).read_bytes()})
    assert not (directory / "remote-result.json").exists()
    row = h.inspect(tmp_path, RID)[0]
    assert row["classification"] == "retired_outcome_unknown"
    assert row["states"]["completion"] == "running"
    assert "project_reconciliation" not in row
    assert ledger.active_request_ids(tmp_path) == []
    assert ledger.reconcile_all(tmp_path) == []
    prefix = cmd[:3]
    inspected = json.loads(subprocess.check_output(prefix + ["historical-inspect", RID], text=True))
    assert inspected[0]["classification"] == "retired_outcome_unknown"
    assert inspected[0]["states"]["completion"] == "running"
    assert json.loads(subprocess.check_output(prefix + ["reconcile"], text=True)) == {"requests": 0}
    assert ledger.summary(tmp_path)["retired_unknown_outcome_requests"] == 1
    with pytest.raises(ledger.LedgerConflict, match="retired"):
        ledger.accept(tmp_path, hr.request(historical_form=False), message_id="again", receive_count=1)
    for operation in (execution.submit_prepared, execution.observe_submitted):
        with pytest.raises(ledger.LedgerConflict, match="retired"):
            operation(tmp_path, RID, host_factory=lambda _: pytest.fail("remote access"))
    with pytest.raises(ValueError, match="another decision"):
        s.supersede(tmp_path, RID, **dict(kw, reason="different"))
    with pytest.raises(ValueError, match="another review"):
        hr.retire(tmp_path, digest=kw["evidence_sha256"])
    # Deliberately check all remaining evidence and the predecessor on every startup.
    marker = h.retirement_path(tmp_path, RID)
    marker.write_bytes(marker.read_bytes() + b"\n")
    with pytest.raises(ValueError, match="marker or manifest"):
        ledger.reconcile_all(tmp_path)


@pytest.mark.parametrize("mutation", ["extra", "missing", "state", "transport", "claim",
    "inspection", "release", "marker", "manifest", "old_digest", "new_digest", "command",
    "terminal_observation", "before_marker", "other_observation_fields", "wrong_observed_command",
    "operator_target", "operator_pipeline", "operator_time", "confirmation"])
def test_refusal(tmp_path, prior, mutation):
    directory, _, _ = prior
    kw = change(tmp_path, prior)
    if mutation == "extra":
        save(directory / "unexpected.json", {})
    elif mutation == "missing":
        (directory / "transport.json").unlink()
    elif mutation in {"state", "transport", "claim", "inspection", "release", "marker"}:
        path = {"state": directory / "state.json", "transport": directory / "transport.json",
                "claim": directory / "original-ssm-receipt-claim.json",
                "inspection": directory / "project-inspection-0001.done.json",
                "release": project.path(tmp_path, RID), "marker": h.retirement_path(tmp_path, RID)}[mutation]
        path.write_bytes(path.read_bytes() + b"\n")
    elif mutation == "manifest":
        kw["predecessor_manifest"] = deepcopy(kw["predecessor_manifest"])
        kw["predecessor_manifest"][0]["size"] += 1
    elif mutation == "old_digest":
        kw["predecessor_evidence_sha256"] = "0" * 64
    elif mutation == "command":
        kw["command_id"] = mr.OTHER_COMMAND
    elif mutation == "terminal_observation":
        change(tmp_path, prior, status="Success")
    elif mutation == "before_marker":
        change(tmp_path, prior, at=RETIRED)
    elif mutation == "other_observation_fields":
        hr._observation(directory, {"status": "InvocationDoesNotExist", "result": None}, command=COMMAND, at=LATER)
    elif mutation == "wrong_observed_command":
        hr._observation(directory, {"status": "InvocationDoesNotExist"}, command=mr.OTHER_COMMAND, at=LATER)
    elif mutation.startswith("operator_"):
        value = json.loads(kw["observation_json"])
        if mutation == "operator_target":
            value["target"]["instance_id"] = "i-" + "b" * 17
        elif mutation == "operator_pipeline":
            value["pipeline"]["pipeline_id"] = hr.OTHER
        else:
            value["observed_at"] = RETIRED
        kw["observation_json"] = json.dumps(value)
        kw["observation_sha256"] = sha256(kw["observation_json"].encode()).hexdigest()
    elif mutation == "confirmation":
        kw["confirm_unknown"] = False
    kw["evidence_sha256"] = "0" * 64 if mutation == "new_digest" else h._snapshot(tmp_path, RID)[2]
    before = hr.contents(tmp_path)
    with pytest.raises(ValueError):
        s.supersede(tmp_path, RID, **kw)
    assert not h.supersession_path(tmp_path, RID).exists()
    assert hr.contents(tmp_path) == before


@pytest.mark.parametrize("published", [False, True])
def test_interruption(tmp_path, prior, monkeypatch, published):
    kw = change(tmp_path, prior)
    def interrupted(path, receipt):
        if published:
            save(path, receipt)
        else:
            (path.parent / ("." + path.name + "-interrupted")).write_text("staging")
        raise OSError("interrupted")
    with monkeypatch.context() as patch:
        patch.setattr(h, "save", interrupted)
        with pytest.raises(OSError, match="interrupted"):
            s.supersede(tmp_path, RID, **kw)
    assert h.supersession_path(tmp_path, RID).exists() is published
    if not published:
        with pytest.raises(ValueError, match="evidence differs"):
            ledger.reconcile_all(tmp_path)
    receipt = s.supersede(tmp_path, RID, **kw)
    assert s.supersede(tmp_path, RID, **kw) == receipt
    assert ledger.reconcile_all(tmp_path) == []


def test_concurrent_decision(tmp_path, prior, monkeypatch):
    kw = change(tmp_path, prior)
    entered, proceed = threading.Event(), threading.Event()
    def paused(path, receipt):
        entered.set()
        assert proceed.wait(10)
        save(path, receipt)
    monkeypatch.setattr(h, "save", paused)
    with ThreadPoolExecutor(2) as pool:
        first = pool.submit(s.supersede, tmp_path, RID, **kw)
        assert entered.wait(10)
        try:
            competing = pool.submit(s.supersede, tmp_path, RID, **dict(kw, reason="conflicting"))
            with pytest.raises(RuntimeError, match="another gateway dispatcher"):
                competing.result(timeout=10)
        finally:
            proceed.set()
        receipt = first.result(timeout=10)
    assert s.supersede(tmp_path, RID, **kw) == receipt


@pytest.mark.parametrize("mutation", ["missing_marker", "symlink", "changed_state", "changed_successor",
                                      "missing_successor", "restored_observation"])
def test_startup_revalidates_and_identity_remains_fenced(tmp_path, prior, mutation):
    directory, _, kw = prior
    old_observation = (directory / "dispatch-observation.json").read_bytes()
    s.supersede(tmp_path, RID, **change(tmp_path, prior))
    path = h.supersession_path(tmp_path, RID)
    if mutation == "missing_marker":
        h.retirement_path(tmp_path, RID).unlink()
    elif mutation == "symlink":
        other = path.with_name("outside")
        path.rename(other)
        path.symlink_to(other)
    elif mutation == "changed_state":
        state = directory / "state.json"
        state.write_bytes(state.read_bytes() + b"\n")
    elif mutation == "changed_successor":
        value = json.loads(path.read_text())
        value["command_id"] = mr.OTHER_COMMAND
        save(path, value)
    elif mutation == "missing_successor":
        path.unlink()
    else:
        (directory / "dispatch-observation.json").write_bytes(old_observation)
    with pytest.raises(ValueError):
        ledger.reconcile_all(tmp_path)
    with pytest.raises(ledger.LedgerConflict, match="retired"):
        execution.submit_prepared(tmp_path, RID, host_factory=lambda _: pytest.fail("remote access"))
