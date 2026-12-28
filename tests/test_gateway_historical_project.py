"""Actual historical pending -> released shape, with no AWS or producer execution."""
import copy
import json
import os
from pathlib import Path
import subprocess
import sys

import pytest

from zog.host_deploy.gateway import historical as h, historical_project as hp, ledger, protocol
from zog.host_deploy.gateway.historical_project_reader import script
from zog.host_deploy.workspace import save
from test_gateway_historical_reconciliation import (
    RID, WORKSPACE, REV, PIPELINE, COMMAND, AT, LATER, request, store_state, _claim,
    _observation, _inspection_triplet, contents,
)

OLD = "earlier-inspection"
NEW = "later-inspection"
ATTEMPT = "image-" + "a" * 32
TARGET = {"account_id": "123456789012", "region": "us-east-1", "instance_id": "i-" + "a" * 17}


def fixture(root, *, missing_prior_digest=None, changed_result=False):
    value = request()
    value["parameters"] = {"lane": hp.LANE, "task": hp.TASK}
    directory, state = store_state(root, value, (
        ("admission", "admitted"), ("dispatch", "prepared"), ("dispatch", "submitted"),
        ("completion", "pending"), ("completion", "running")))
    template = {"schema": "image-build-remote-operation-v1", "operation_id": RID,
                "operation": "pipeline.submit", "source": {"repository": "zog144/image-build"},
                "arguments": {"mode": "image", "targets": hp.TARGETS}}
    project = str(root / "project")
    binding = {"schema": 4, "kind": template["schema"], "direct_forward": True,
               "request_id": RID, "workspace_id": WORKSPACE, "lane": hp.LANE,
               "project_root": project, "controller_config": project + "/controller.json",
               "python_executable": sys.executable, "target": TARGET,
               "remote_request": template, "remote_request_sha256": hp._digest(template)}
    dispatch = {"schema": 1, "request_id": RID, "request_sha256": state["request_sha256"],
                "binding": binding, "binding_sha256": hp._digest(binding), "phase": "submitted",
                "prepared_at": AT, "attempt_started_at": AT, "submitted_at": AT, "command_id": COMMAND}
    save(directory / "dispatch.json", dispatch)
    original = {"request_id": RID, "source_revision": REV, "pipeline_id": PIPELINE,
                "status": "pending", "uncertainty": False}
    claim = {"schema": "host-deploy-project-current-legacy-receipt-v1", "request_id": RID,
             "command_id": COMMAND, "compiler_instance_id": TARGET["instance_id"],
             "remote_request_sha256": binding["remote_request_sha256"],
             "source_repository": "zog144/image-build", "source_revision": REV, "pipeline_id": PIPELINE,
             "producer_status": "pending", "result_sha256": "c" * 64, "result_bytes": 512,
             "receipt_sha256": "d" * 64, "raw_result_digest_verified": False,
             "selected_project_observation_required": True, "producer": original,
             "declared_result_sha256": "c" * 64, "declared_result_bytes": 512,
             "compilation_authorized": False}
    _claim(directory, dispatch, claim)
    resolved = dict(template, source=dict(template["source"], revision=REV))
    result = {"schema": "image-build-remote-result-v1", "operation_id": RID,
              "operation_type": "pipeline.submit", "source_repository": "zog144/image-build",
              "source_revision": REV, "pipeline_id": PIPELINE, "status": "pending",
              "terminal_outcome": None, "uncertainty": False, "attempt_ids": [ATTEMPT]}
    old_evidence = {"request_sha256": hp._digest(resolved), "producer_request_sha256": hp._digest(resolved),
                    "binding_sha256": hp._digest({"pipeline_id": PIPELINE}),
                    "pipeline_sha256": "b" * 64, "result_sha256": hp._digest(result), "attempt_statuses": {}}
    if missing_prior_digest is not None:
        # Model an authenticated but incomplete prior readback, including
        # its matching retained Gateway observation hash.
        old_evidence[missing_prior_digest] = None
    old_evidence["evidence_sha256"] = hp._digest(old_evidence)
    previous = {"schema": h._PROJECT_OBSERVATION, "project_root": project, "project_owner_uid": hp.OWNER,
                "request_id": RID, "operation_id": RID, "source_revision": REV, "pipeline_id": PIPELINE,
                "pipeline_status": "pending", "attempt_ids": [ATTEMPT], "evidence": old_evidence,
                "evidence_source": "local-selected-project", "producer_status": "pending",
                "terminal_outcome": None, "terminal_confirmed": False, "uncertainty": True,
                "mutation": False, "execution_authorized": False}
    latest = {"schema": h._DIRECT_OBSERVATION, "command_id": COMMAND, "inspection_command_id": OLD,
              "compiler_instance_id": TARGET["instance_id"], "status": "reconciled-project",
              "producer": dict(original, uncertainty=True, evidence_sha256=old_evidence["evidence_sha256"])}
    _observation(directory, latest)
    _inspection_triplet(directory, dispatch, 1, OLD)
    # Exact relevant producer record shapes from the old Image-build release
    # path: release flag first, every attempt then final status. The original
    # producer result remains pending rather than claiming a successful build.
    pipeline = {"schema": 1, "pipeline_id": PIPELINE,
                "owner": {"contract": template["schema"], "operation_id": RID,
                          "source_repository": "zog144/image-build", "source_revision": REV},
                "operation": "image", "arguments": {"targets": hp.TARGETS},
                "attempts": {"image": ATTEMPT}, "released": True, "status": "released"}
    project_path = Path(project)
    op = project_path / "state/image-build/remote-operations" / RID
    save(project_path / "gateway-requests" / RID / "request.json", resolved)
    save(op / "request.json", resolved)
    save(op / "binding.json", {"pipeline_id": PIPELINE})
    if changed_result:
        # A change in the complete result, not in the reader's identity/
        # status projection. Observe the actual changed file with the
        # fixed collector below instead of manufacturing a digest.
        result["allowed_next_operations"] = ["different-operation"]
    save(op / "result.json", result)
    save(project_path / "state/image-build/pipelines" / PIPELINE / "pipeline.json", pipeline)
    save(project_path / "state/image-build/attempts" / ATTEMPT / "status.json", {"status": "released"})
    # Execute the actual fixed *read-only* collector against the disposable
    # Project. Native wire fixtures substitute the accepted owner UID only;
    # no live Host, compilation or AWS command is used by the test.
    prepared = hp.prepare(root, RID, evidence_sha256=h.inspect(root, RID)[0]["evidence_sha256"])
    output = subprocess.check_output(["bash", "-c", prepared["script"]], text=True)
    report = json.loads(output)
    assert report["project_owner_uid"] == os.getuid()
    assert report["pipeline"]["status"] == "released"
    assert report["result"]["status"] == "pending"
    report["project_owner_uid"] = hp.OWNER
    reseal(report)
    return directory, dispatch, previous, report, prepared


def reseal(report):
    report["evidence_sha256"] = hp._digest({k: v for k, v in report.items() if k != "evidence_sha256"})


def invocation(cid, report, start, end):
    return {"CommandId": cid, "InstanceId": TARGET["instance_id"], "DocumentName": "AWS-RunShellScript",
            "Status": "Success", "ResponseCode": 0, "ExecutionStartDateTime": start,
            "ExecutionEndDateTime": end, "StandardOutputContent": json.dumps(report)}


class ReadOnlyAWS:
    def __init__(self, prior, report, prepared):
        self.previous = invocation(OLD, prior, "2025-12-31T23:59:30Z", "2025-12-31T23:59:40Z")
        self.newer = invocation(NEW, report, LATER, "2026-01-01T00:01:15Z")
        self.command = {"CommandId": NEW, "DocumentName": "AWS-RunShellScript",
                        "InstanceIds": [TARGET["instance_id"]], "Targets": [],
                        "Parameters": {"commands": [prepared["script"]]}}
        self.reads = []

    def list_commands(self, *, CommandId):
        assert CommandId == NEW
        self.reads.append("command")
        return {"Commands": [self.command]}

    def get_command_invocation(self, *, CommandId, InstanceId):
        assert InstanceId == TARGET["instance_id"]
        self.reads.append(CommandId)
        return self.previous if CommandId == OLD else self.newer


def run(root, prepared, aws, **kwargs):
    return hp.reconcile(root, RID, evidence_sha256=prepared["base_evidence_sha256"],
                        inspection_command_id=NEW, review_reference="fixture-review",
                        confirm_release=True, client_factory=lambda target: aws, **kwargs)


def test_pending_to_released_preserves_original_and_retirement(tmp_path):
    directory, _, previous, report, prepared = fixture(tmp_path)
    before = contents(directory)
    assert h.inspect(tmp_path, RID)[0]["classification"] == "active"
    assert not (directory / "remote-result.json").exists()
    aws = ReadOnlyAWS(previous, report, prepared)
    proof = run(tmp_path, prepared, aws)
    assert proof == {"outcome": "released", "producer_status": "pending", "compilation_success": False,
                     "inspection_command_id": NEW, "pipeline_id": PIPELINE, "attempt_ids": [ATTEMPT]}
    assert aws.reads == ["command", OLD, NEW]
    assert contents(directory) == before
    assert not (directory / "remote-result.json").exists()
    # The receipt is independent, exact retry must not call AWS again.
    receipt = hp.path(tmp_path, RID).read_bytes()
    aws.reads.clear()
    assert run(tmp_path, prepared, aws) == proof
    assert not aws.reads and hp.path(tmp_path, RID).read_bytes() == receipt
    row = h.inspect(tmp_path, RID)[0]
    assert row["classification"] == "completed" and row["project_reconciliation"] == proof
    assert row["states"]["completion"] == "running"
    assert row["evidence_sha256"] != prepared["base_evidence_sha256"]
    with pytest.raises(ValueError, match="changed"):
        h.retire(tmp_path, RID, evidence_sha256=prepared["base_evidence_sha256"],
                 review_reference="retire-review", confirm_obsolete=True)
    retired = h.retire(tmp_path, RID, evidence_sha256=row["evidence_sha256"],
                       review_reference="retire-review", confirm_obsolete=True)
    assert retired["disposition"] == "obsolete"
    assert contents(directory) == before and hp.path(tmp_path, RID).read_bytes() == receipt
    assert ledger.reconcile_all(tmp_path) == []
    with pytest.raises(ledger.LedgerConflict, match="retired"):
        ledger.load_request(tmp_path, RID)
    hp.path(tmp_path, RID).write_bytes(receipt + b"\n")
    with pytest.raises(ValueError, match="evidence differs"):
        ledger.reconcile_all(tmp_path)


@pytest.mark.parametrize("mutation", [
    "request", "producer_request", "binding", "owner", "revision", "pipeline_id", "project",
    "owner_uid", "attempt", "missing_attempt", "attempt_pending", "release_flag",
    "release_status", "fabricated_success", "result_pipeline", "result_revision", "result_missing",
    "digest", "record_digest", "changed_result_digest", "old_attempt", "old_digest", "target", "new_command",
    "script", "time", "nonterminal_transport", "missing_triplet", "changed_history",
])
def test_incorrect_or_incomplete_evidence_refused(tmp_path, mutation):
    directory, _, previous, report, prepared = fixture(tmp_path)
    if mutation == "request":
        report["request"]["operation_id"] = "2" * 32
    elif mutation == "producer_request":
        report["producer_request"]["source"]["revision"] = "2" * 40
    elif mutation == "binding":
        report["binding"]["pipeline_id"] = "2" * 32
    elif mutation == "owner":
        report["pipeline"]["owner"]["operation_id"] = "2" * 32
    elif mutation == "revision":
        report["pipeline"]["owner"]["source_revision"] = "2" * 40
    elif mutation == "pipeline_id":
        report["pipeline"]["pipeline_id"] = "2" * 32
    elif mutation == "project":
        report["project_root"] = "/another/project"
    elif mutation == "owner_uid":
        report["project_owner_uid"] += 1
    elif mutation == "attempt":
        report["pipeline"]["attempts"]["image"] = "image-" + "b" * 32
    elif mutation == "missing_attempt":
        report["attempt_statuses"] = {}
    elif mutation == "attempt_pending":
        report["attempt_statuses"][ATTEMPT]["status"] = "pending"
    elif mutation == "release_flag":
        report["pipeline"]["released"] = False
    elif mutation == "release_status":
        report["pipeline"]["status"] = "pending"
    elif mutation == "fabricated_success":
        report["result"]["status"] = "completed"
    elif mutation == "result_pipeline":
        report["result"]["pipeline_id"] = "2" * 32
    elif mutation == "result_revision":
        report["result"]["source_revision"] = "2" * 40
    elif mutation == "result_missing":
        del report["result"]
    elif mutation == "record_digest":
        report["record_sha256"]["binding"] = "0" * 64
    elif mutation == "changed_result_digest":
        report["record_sha256"]["result"] = "0" * 64
    elif mutation == "old_attempt":
        previous["attempt_ids"] = ["image-" + "b" * 32]
    elif mutation == "old_digest":
        previous["evidence"]["pipeline_sha256"] = "0" * 64
    if mutation != "digest":
        reseal(report)
    else:
        report["evidence_sha256"] = "0" * 64
    aws = ReadOnlyAWS(previous, report, prepared)
    if mutation == "target":
        aws.newer["InstanceId"] = "i-" + "b" * 17
    elif mutation == "new_command":
        aws.newer["CommandId"] = COMMAND
    elif mutation == "script":
        aws.command["Parameters"]["commands"] = ["printf fabricated"]
    elif mutation == "time":
        aws.newer["ExecutionStartDateTime"] = AT
    elif mutation == "nonterminal_transport":
        aws.newer["Status"] = "InProgress"
    elif mutation == "missing_triplet":
        (directory / "project-inspection-0001.done.json").unlink()
        # Match the changed digest so the structural refusal is exercised.
        prepared["base_evidence_sha256"] = h.inspect(tmp_path, RID)[0]["evidence_sha256"]
    elif mutation == "changed_history":
        with (directory / "state.json").open("a") as stream:
            stream.write("\n")
    before = contents(directory)
    with pytest.raises((ValueError, KeyError, TypeError)):
        run(tmp_path, prepared, aws)
    assert not hp.path(tmp_path, RID).exists()
    assert contents(directory) == before
    assert h.inspect(tmp_path, RID)[0]["classification"] in {"active", "uncertain"}
    assert not h.has_retirement(tmp_path, RID)


@pytest.mark.parametrize(("missing_prior_digest", "changed_result"), [
    ("result_sha256", False),
    ("producer_request_sha256", False),
    ("binding_sha256", False),
    ("result_sha256", True),
    (None, True),
])
def test_complete_prior_digests_required_even_with_authenticated_later_release(
        tmp_path, missing_prior_digest, changed_result):
    directory, _, previous, report, prepared = fixture(
        tmp_path, missing_prior_digest=missing_prior_digest, changed_result=changed_result)
    original = contents(directory)
    original_result_path = Path(previous["project_root"]) / "state/image-build/remote-operations" / RID / "result.json"
    later_result = json.loads(original_result_path.read_text())
    before_result = original_result_path.read_bytes()
    assert report["result"]["status"] == later_result["status"] == "pending"
    assert report["pipeline"]["status"] == "released"
    assert report["record_sha256"]["result"] == hp._digest(later_result)
    assert "allowed_next_operations" not in report["result"]
    if changed_result:
        assert later_result["allowed_next_operations"] == ["different-operation"]
        original_result = dict(later_result)
        del original_result["allowed_next_operations"]
        assert hp._digest(original_result) != report["record_sha256"]["result"]
        if missing_prior_digest is None:
            assert previous["evidence"]["result_sha256"] == hp._digest(original_result)
    if missing_prior_digest is not None:
        assert previous["evidence"][missing_prior_digest] is None
    # The old report's evidence hash is valid and exactly bound to the
    # retained observation. The refusal must not rely on a stale hash.
    assert previous["evidence"]["evidence_sha256"] == hp._digest(
        {key: val for key, val in previous["evidence"].items() if key != "evidence_sha256"})
    assert previous["evidence"]["evidence_sha256"] in (directory / "dispatch-observation.json").read_text()
    row = h.inspect(tmp_path, RID)[0]
    assert row["classification"] == "active"
    assert row["evidence_sha256"] == prepared["base_evidence_sha256"]
    aws = ReadOnlyAWS(previous, report, prepared)
    reason = ("complete prior record digests" if missing_prior_digest is not None
              else "original protected result evidence changed")
    with pytest.raises(ValueError, match=reason):
        run(tmp_path, prepared, aws)
    assert aws.reads == ["command", OLD, NEW]
    assert not hp.path(tmp_path, RID).exists()
    row = h.inspect(tmp_path, RID)[0]
    assert row["classification"] == "active"
    with pytest.raises(ValueError, match="no retirement"):
        h.retire(tmp_path, RID, evidence_sha256=row["evidence_sha256"],
                 review_reference="retire-review", confirm_obsolete=True)
    assert not h.has_retirement(tmp_path, RID)
    with pytest.raises(ledger.LedgerConflict, match="historical-inspect"):
        ledger.reconcile_all(tmp_path)
    assert contents(directory) == original
    assert original_result_path.read_bytes() == before_result


@pytest.mark.parametrize("published", [False, True])
def test_interrupted_reconciliation_exact_retry(tmp_path, monkeypatch, published):
    directory, _, previous, report, prepared = fixture(tmp_path)
    before = contents(directory)
    aws = ReadOnlyAWS(previous, report, prepared)
    real_save = hp.save
    def interrupt(path, value):
        if published:
            real_save(path, value)
        else:
            (path.parent / ".abandoned-staging").write_text("not a receipt")
        raise RuntimeError("interrupted")
    monkeypatch.setattr(hp, "save", interrupt)
    with pytest.raises(RuntimeError, match="interrupted"):
        run(tmp_path, prepared, aws)
    assert hp.path(tmp_path, RID).exists() is published
    monkeypatch.setattr(hp, "save", real_save)
    aws.reads.clear()
    assert run(tmp_path, prepared, aws)["outcome"] == "released"
    assert aws.reads == ([] if published else ["command", OLD, NEW])
    assert contents(directory) == before


def test_installed_cli_full_reconciliation(tmp_path):
    directory, _, previous, report, prepared = fixture(tmp_path)
    before = contents(directory)
    aws = ReadOnlyAWS(previous, report, prepared)
    # Provider API fixture only: real installed entrypoint, no live AWS.
    fake = tmp_path / "fake"
    fake.mkdir()
    (fake / "boto3.py").write_text("""
import json, os
data=json.loads(os.environ['PROJECT_AWS_FIXTURE'])
class Session:
    def __init__(self, *, region_name):
        assert region_name == 'us-east-1'
    def client(self, name):
        assert name in ('ssm','sts')
        return self
    def get_caller_identity(self):
        return {'Account':'123456789012'}
    def list_commands(self, *, CommandId):
        return {'Commands':[data['command']]}
    def get_command_invocation(self, *, CommandId, InstanceId):
        return data['previous'] if CommandId == 'earlier-inspection' else data['newer']
""")
    env = dict(os.environ, PYTHONPATH=str(fake),
               PROJECT_AWS_FIXTURE=json.dumps({"command": aws.command, "previous": aws.previous, "newer": aws.newer}))
    cli = ["host-deploy-gateway", "--state-directory", str(tmp_path)]
    def command(*args):
        return json.loads(subprocess.check_output(cli + list(args), text=True, env=env))
    assert command("historical-project-prepare", RID, "--evidence-sha256",
                   prepared["base_evidence_sha256"]) == prepared
    assert command("historical-project-reconcile", RID, "--evidence-sha256",
                   prepared["base_evidence_sha256"], "--inspection-command-id", NEW,
                   "--review-reference", "cli-review", "--confirm-release")["outcome"] == "released"
    row = command("historical-inspect", RID)[0]
    assert row["project_reconciliation"]["compilation_success"] is False
    assert row["classification"] == "completed"
    assert command("historical-retire", RID, "--evidence-sha256", row["evidence_sha256"],
                   "--review-reference", "retire-review", "--confirm-obsolete")["disposition"] == "obsolete"
    assert command("reconcile") == {"requests": 0}
    assert contents(directory) == before
