"""Operator-only, append-only release reconciliation of a submitted PR64 Project.

Only read existing AWS invocation results. Never submit, resume, cancel or
change the producer, original Gateway state, observations or CommandIds.
"""
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path, PurePosixPath
import re

from ..workspace import save
from . import historical as h, protocol
from .historical_project_reader import script as reader_script

DIRECTORY = "historical-project-releases"
SCHEMA = "host-deploy-historical-project-release-v1"
REPORT = "host-deploy-historical-project-release-observation-v1"
TARGETS = ["libpng-final", "freetype-final", "fontconfig-final"]
LANE = "gateway-first-fonts-runtime"
TASK = "graphics-fonts-image-v1"
OWNER = 24201
COMMAND = re.compile(r"[A-Za-z0-9-]{1,128}")
ATTEMPT = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,127}")


def _digest(value):
    return hashlib.sha256(protocol.canonical_bytes(value)).hexdigest()


def _sha(value):
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def _require(condition, reason):
    if not condition:
        raise ValueError(reason)


def _exact(value, fields, reason):
    _require(type(value) is dict and set(value) == fields, reason)


def _hash(value):
    return isinstance(value, str) and h._DIGEST.fullmatch(value) is not None


def _canonical_path(value):
    return (isinstance(value, str) and value.startswith("/")
            and str(PurePosixPath(value)) == value
            and all(part not in ("", ".", "..") for part in value.split("/")[1:])
            and all(33 <= ord(ch) != 127 for ch in value))


def path(root, rid):
    return h._directory(root, DIRECTORY) / (h._identity(rid) + ".json")


def manifest_name(rid):
    return "gateway/" + DIRECTORY + "/" + rid + ".json"


def _base(root, rid):
    directory, files, _ = h._snapshot(root, rid)
    files = [item for item in files if item["path"] != manifest_name(rid)]
    return directory, files, _digest(files)


def _state(directory, rid):
    value = protocol._validate_state_with_request(
        h._json(directory / "state.json"), h._historical_request)
    _require(value["request_id"] == rid, "historical request identity differs")
    return value


def _original_claim(directory, state, files):
    """Validate the unchanged submitted Fonts contract and pending claim."""
    from .ledger import _validate_dispatch_record, _detached_json
    rid = state["request_id"]
    request = state["request"]
    stages = state["states"]
    _require(request["operation"] == "build.submit" and "source" not in request
             and request["parameters"] == {"lane": LANE, "task": TASK}
             and stages["acceptance"] == "accepted" and stages["admission"] == "admitted"
             and stages["dispatch"] == "submitted" and stages["completion"] == "running",
             "requires the retained submitted, nonterminal historical Fonts request")
    names = {item["path"] for item in files}
    local = {name for name in names if not name.startswith("gateway/")}
    _require({"state.json", "dispatch.json", "original-ssm-receipt-claim.json",
              "dispatch-observation.json"} <= local
             and not {"remote-result.json", "generic-pipeline.json"} & local
             and {name for name in local if not name.startswith("project-inspection-")}
                 <= h._BASIC | h._EXECUTION,
             "original Project evidence is missing or conflicts with release reconciliation")
    dispatch = _validate_dispatch_record(h._json(directory / "dispatch.json"), state)
    binding = dispatch["binding"]
    fields = {"schema", "kind", "direct_forward", "request_id", "workspace_id",
              "lane", "project_root", "controller_config", "python_executable",
              "target", "remote_request", "remote_request_sha256"}
    template = {"schema": "image-build-remote-operation-v1", "operation_id": rid,
                "operation": "pipeline.submit", "source": {"repository": "zog144/image-build"},
                "arguments": {"mode": "image", "targets": TARGETS}}
    _require(set(binding) in (fields, fields | {"controller_sha256"})
             and binding["schema"] == 4 and binding["kind"] == template["schema"]
             and binding["direct_forward"] is True and binding["lane"] == LANE
             and dispatch["phase"] == "submitted"
             and _canonical_path(binding["project_root"])
             and _canonical_path(binding["controller_config"])
             and Path(binding["controller_config"]).parent == Path(binding["project_root"])
             and Path(binding["controller_config"]).name in
                 ("controller.json", "controller-" + LANE + "-inherited-v1.json")
             and _canonical_path(binding["python_executable"])
             and ("controller_sha256" not in binding or _hash(binding["controller_sha256"]))
             and binding["remote_request"] == template
             and binding["remote_request_sha256"] == _digest(template),
             "frozen PR64 Project dispatch differs")
    target = binding["target"]
    _exact(target, {"account_id", "region", "instance_id"}, "invalid original compiler target")
    _require(isinstance(target["account_id"], str) and re.fullmatch(r"[0-9]{12}", target["account_id"])
             and isinstance(target["region"], str) and re.fullmatch(r"[a-z0-9-]{1,64}", target["region"])
             and isinstance(target["instance_id"], str) and re.fullmatch(r"i-[0-9a-f]{8,32}", target["instance_id"]),
             "invalid original compiler target")
    _require(h._matches_external_intents(directory.parents[1], names - local, state, dispatch, []),
             "unresolved separate send intent or reservation")
    if "transport.json" in names:
        transport = h._json(directory / "transport.json")
        _require(transport.get("schema") == 1 and transport.get("request_id") == rid
                 and transport.get("request_sha256") == state["request_sha256"]
                 and isinstance(transport.get("deliveries"), list)
                 and transport.get("acknowledgement") in {"pending", "delete_attempting", "acked", "delete_uncertain"},
                 "SQS transport evidence differs")

    retained = h._json(directory / "original-ssm-receipt-claim.json")
    _exact(retained, {"schema", "request_id", "command_id", "binding_sha256",
                      "claim_sha256", "claim"}, "original SSM receipt claim shape differs")
    claim, claim_sha = _detached_json(retained["claim"], "original SSM receipt claim")
    _require(type(retained["schema"]) is int and retained["schema"] == 1
             and retained["request_id"] == rid and retained["command_id"] == dispatch["command_id"]
             and retained["binding_sha256"] == dispatch["binding_sha256"]
             and retained["claim_sha256"] == claim_sha,
             "original SSM receipt claim digest or binding differs")
    original = h._project_claim(claim, dispatch)
    _require(original["status"] == "pending" and original["pipeline_id"] is not None,
             "original producer is not the identified pending pipeline")
    _require({name for name in local if name.startswith("project-inspection-")} ==
             {"project-inspection-0001." + kind + ".json" for kind in ("intent", "command", "done")},
             "original single protected inspection journal is missing or has unresolved additional inspections")
    return dispatch, original, names


def _original(directory, state, files):
    """Additionally validate the original observation bytes and inspection."""
    dispatch, original, names = _original_claim(directory, state, files)
    rid, target = state["request_id"], dispatch["binding"]["target"]
    envelope = h._json(directory / "dispatch-observation.json")
    _exact(envelope, {"schema", "request_id", "command_id", "observed_at", "observation"},
           "prior Project observation envelope differs")
    _require(type(envelope["schema"]) is int and envelope["schema"] == 1
             and envelope["request_id"] == rid and envelope["command_id"] == dispatch["command_id"],
             "prior Project observation identity differs")
    h.protocol._timestamp(envelope["observed_at"])
    prior = envelope["observation"]
    _exact(prior, {"schema", "command_id", "inspection_command_id", "compiler_instance_id",
                   "status", "producer"}, "prior Project observation shape differs")
    _require(prior["schema"] == h._DIRECT_OBSERVATION and prior["status"] == "reconciled-project"
             and prior["command_id"] == dispatch["command_id"]
             and prior["compiler_instance_id"] == target["instance_id"]
             and isinstance(prior["inspection_command_id"], str)
             and COMMAND.fullmatch(prior["inspection_command_id"])
             and prior["inspection_command_id"] != dispatch["command_id"],
             "prior Project observation identity differs")
    producer = h._producer(prior["producer"], rid, readback=True)
    h._compatible_producer(original, producer)
    _require(producer["status"] == "pending" and producer["uncertainty"] is True
             and producer["pipeline_id"] == original["pipeline_id"],
             "prior Project evidence is not the same pending operation")
    h._check_project_inspections(directory, names, dispatch,
        {"pipeline_id": original["pipeline_id"],
         "inspection_command_id": prior["inspection_command_id"]}, prior)
    return dispatch, original, prior, envelope["observed_at"]


def _read_report(stdout):
    _require(isinstance(stdout, str) and 0 < len(stdout.encode("utf-8")) <= 24000,
             "missing or oversized authenticated Project readback")
    result = json.loads(stdout, object_pairs_hook=protocol._pairs)
    _require(type(result) is dict, "Project readback must be a JSON object")
    return result


def _time(value):
    _require(isinstance(value, str), "missing authenticated inspection time")
    time = datetime.fromisoformat(value.replace("Z", "+00:00"))
    _require(time.tzinfo is not None, "invalid authenticated inspection time")
    return time.astimezone(timezone.utc)


def _invocation(value, command_id, instance):
    # Keep only fields from authenticated GetCommandInvocation; never echo
    # other AWS output, script arguments, credentials or stderr.
    _require(type(value) is dict and value.get("CommandId") == command_id
             and value.get("InstanceId") == instance
             and value.get("Status") == "Success"
             and type(value.get("ResponseCode")) is int and value["ResponseCode"] == 0
             and value.get("DocumentName") == "AWS-RunShellScript",
             "authenticated inspection CommandId, Host or completion differs")
    result = {key: value[key] for key in ("CommandId", "InstanceId", "Status", "ResponseCode",
        "DocumentName", "ExecutionStartDateTime", "ExecutionEndDateTime", "StandardOutputContent")}
    _require(_time(result["ExecutionEndDateTime"]) >= _time(result["ExecutionStartDateTime"]),
             "authenticated inspection times differ")
    _read_report(result["StandardOutputContent"])
    return result


def _attempt_ids(value):
    _require(type(value) is list and 0 < len(value) <= 24
             and all(isinstance(item, str) and ATTEMPT.fullmatch(item) for item in value)
             and len(set(value)) == len(value), "missing, malformed or duplicate Project attempts")
    return sorted(value)


def _prior_report(value, dispatch, original, prior):
    binding = dispatch["binding"]
    _exact(value, {"schema", "project_root", "project_owner_uid", "request_id", "operation_id",
                   "source_revision", "pipeline_id", "pipeline_status", "attempt_ids", "evidence",
                   "evidence_source", "producer_status", "terminal_outcome", "terminal_confirmed",
                   "uncertainty", "mutation", "execution_authorized"},
           "original protected readback fields differ")
    _require(value.get("schema") == h._PROJECT_OBSERVATION
             and value.get("project_root") == binding["project_root"]
             and type(value.get("project_owner_uid")) is int and value["project_owner_uid"] == OWNER
             and value.get("request_id") == dispatch["request_id"]
             and value.get("operation_id") == dispatch["request_id"]
             and value.get("source_revision") == original["source_revision"]
             and value.get("pipeline_id") == original["pipeline_id"]
             and value.get("pipeline_status") == "pending" and value.get("producer_status") == "pending"
             and value.get("terminal_outcome") is None and value.get("terminal_confirmed") is False
             and value.get("uncertainty") is True and value.get("evidence_source") == "local-selected-project"
             and value.get("mutation") is False and value.get("execution_authorized") is False,
             "original protected readback does not match retained pending Project")
    evidence = value["evidence"]
    _exact(evidence, {"request_sha256", "producer_request_sha256", "binding_sha256",
                      "pipeline_sha256", "result_sha256", "attempt_statuses", "evidence_sha256"},
           "original protected evidence fields differ")
    # A pending readback for this already-bound operation must establish
    # every original record that reconciliation promises to preserve.
    _require(all(_hash(evidence[key]) for key in
                 ("producer_request_sha256", "binding_sha256", "result_sha256")),
             "original protected readback requires complete prior record digests")
    _require(evidence["attempt_statuses"] == {}
             and evidence.get("evidence_sha256") ==
             _digest({key: val for key, val in evidence.items() if key != "evidence_sha256"})
             == prior["producer"]["evidence_sha256"],
             "original protected readback evidence digest differs")
    request = dict(binding["remote_request"], source=dict(binding["remote_request"]["source"],
                   revision=original["source_revision"]))
    _require(evidence.get("request_sha256") == _digest(request)
             and _hash(evidence.get("pipeline_sha256")), "original protected request evidence differs")
    return _attempt_ids(value["attempt_ids"])


def _release_report(value, dispatch, original, attempt_ids):
    binding = dispatch["binding"]
    rid, pipeline_id, revision = dispatch["request_id"], original["pipeline_id"], original["source_revision"]
    _exact(value, {"schema", "project_root", "project_owner_uid", "request_id", "pipeline_id",
                   "evidence_source", "mutation", "execution_authorized", "request", "producer_request",
                   "binding", "pipeline", "attempt_statuses", "result", "record_sha256",
                   "evidence_sha256"}, "authenticated release report fields differ")
    _require(value["schema"] == REPORT and value["project_root"] == binding["project_root"]
             and type(value["project_owner_uid"]) is int and value["project_owner_uid"] == OWNER
             and value["request_id"] == rid and value["pipeline_id"] == pipeline_id
             and value["evidence_source"] == "local-selected-project"
             and value["mutation"] is False and value["execution_authorized"] is False
             and value["evidence_sha256"] ==
                 _digest({key: val for key, val in value.items() if key != "evidence_sha256"}),
             "authenticated release observation identity or digest differs")
    request = dict(binding["remote_request"], source=dict(binding["remote_request"]["source"], revision=revision))
    _require(value["request"] == request and value["producer_request"] == request,
             "original gateway and producer requests differ")
    _require(value["binding"] == {"pipeline_id": pipeline_id},
             "producer operation pipeline binding differs")
    pipeline = value["pipeline"]
    _exact(pipeline, {"schema", "pipeline_id", "owner", "operation", "arguments",
                      "attempts", "released", "status"}, "released pipeline fields differ")
    _require(type(pipeline["schema"]) is int and pipeline["schema"] == 1
             and pipeline["pipeline_id"] == pipeline_id
             and pipeline["owner"] == {"contract": request["schema"], "operation_id": rid,
                  "source_repository": "zog144/image-build", "source_revision": revision}
             and pipeline["operation"] == "image" and pipeline["arguments"] == {"targets": TARGETS}
             and pipeline["released"] is True and pipeline["status"] == "released",
             "owned pipeline is not the fully published release")
    attempts = pipeline["attempts"]
    _require(type(attempts) is dict and set(attempts) == {"image"}
             and _attempt_ids(list(attempts.values())) == attempt_ids,
             "released pipeline attempts differ from original protected readback")
    statuses = value["attempt_statuses"]
    _require(type(statuses) is dict and set(statuses) == set(attempt_ids)
             and all(status == {"status": "released"} for status in statuses.values()),
             "complete released attempt evidence is required")
    result = value["result"]
    _exact(result, {"schema", "operation_id", "operation_type", "source_repository", "source_revision",
                    "pipeline_id", "status", "terminal_outcome", "uncertainty", "attempt_ids"},
           "retained producer result fields differ")
    _require(result["schema"] == "image-build-remote-result-v1" and result["operation_id"] == rid
             and result["operation_type"] == "pipeline.submit"
             and result["source_repository"] == "zog144/image-build"
             and result["source_revision"] == revision and result["pipeline_id"] == pipeline_id
             and result["status"] == "pending" and result["terminal_outcome"] is None
             and type(result["uncertainty"]) is bool and _attempt_ids(result["attempt_ids"]) == attempt_ids,
             "retained original producer result is not matching pending evidence")
    record_sha = value["record_sha256"]
    _exact(record_sha, {"request", "producer_request", "binding", "pipeline", "result", "attempt_statuses"},
           "complete authoritative record digests required")
    _require(all(_hash(record_sha[key]) for key in ("request", "producer_request", "binding", "pipeline", "result"))
             and all(record_sha[key] == _digest(value[key]) for key in ("request", "producer_request", "binding"))
             and record_sha["attempt_statuses"] == {aid: _digest(status) for aid, status in statuses.items()},
             "authoritative record digests differ")
    return value


def _verify_receipt(receipt, directory, state, base, base_digest):
    dispatch, original, prior, observed_at = _original(directory, state, base)
    result = _verify_bound_receipt(receipt, dispatch, original, prior, base_digest)
    _require(_time(receipt["previous"]["ExecutionEndDateTime"]) <= _time(observed_at)
             < _time(receipt["newer"]["ExecutionStartDateTime"]),
             "new inspection is not a later authenticated readback")
    return result


def _verify_bound_receipt(receipt, dispatch, original, prior, base_digest):
    """Shared report checks, not a standalone current release verifier."""
    rid = dispatch["request_id"]
    target = dispatch["binding"]["target"]
    _exact(receipt, {"schema", "request_id", "original_command_id", "binding_sha256",
                     "base_evidence_sha256", "target", "review_reference", "recorded_at",
                     "outcome", "previous", "newer", "script_sha256", "script_origin"},
           "invalid Project release reconciliation receipt")
    _require(receipt["schema"] == SCHEMA and receipt["request_id"] == rid
             and receipt["original_command_id"] == dispatch["command_id"]
             and receipt["binding_sha256"] == dispatch["binding_sha256"]
             and receipt["base_evidence_sha256"] == base_digest and receipt["target"] == target
             and isinstance(receipt["review_reference"], str) and h._REFERENCE.fullmatch(receipt["review_reference"])
             and receipt["outcome"] == "released" and _hash(receipt["script_sha256"])
             and receipt["script_origin"] in {"fixed-reader", "independently-reviewed-read-only"},
             "Project release reconciliation receipt binding differs")
    protocol._timestamp(receipt["recorded_at"])
    if receipt["script_origin"] == "fixed-reader":
        _require(receipt["script_sha256"] == _sha(_script(dispatch, original)),
                 "fixed inspection script identity differs")
    old_id = prior["inspection_command_id"]
    newer = receipt["newer"]
    new_id = newer["CommandId"]
    _require(isinstance(new_id, str) and COMMAND.fullmatch(new_id)
             and new_id not in {old_id, dispatch["command_id"]}, "new inspection CommandId is not distinct")
    old = _invocation(receipt["previous"], old_id, target["instance_id"])
    new = _invocation(newer, new_id, target["instance_id"])
    _require(old == receipt["previous"] and new == newer
             and _time(new["ExecutionEndDateTime"]) <= _time(receipt["recorded_at"])
             and _time(new["ExecutionStartDateTime"]) > _time(old["ExecutionEndDateTime"]),
             "new inspection is not a later authenticated readback")
    old_report = _read_report(old["StandardOutputContent"])
    new_report = _read_report(new["StandardOutputContent"])
    attempts = _prior_report(old_report, dispatch, original, prior)
    _release_report(new_report, dispatch, original, attempts)
    # Unchanged original request, producer binding, and pending result may
    # not be substituted by a later release observation. The pipeline and
    # attempt status records themselves legitimately changed.
    for key in ("request", "producer_request", "binding", "result"):
        earlier = old_report["evidence"][key + "_sha256"]
        _require(earlier == new_report["record_sha256"][key],
                 "original protected " + key + " evidence changed")
    return {"outcome": "released", "producer_status": "pending", "compilation_success": False,
            "inspection_command_id": new_id, "pipeline_id": original["pipeline_id"],
            "attempt_ids": attempts}


def verify(root, rid):
    directory, base, digest = _base(root, rid)
    state = _state(directory, rid)
    return _verify_receipt(h._json(path(root, rid)), directory, state, base, digest)


def _script(dispatch, original):
    binding = dispatch["binding"]
    return reader_script(binding["project_root"], binding["python_executable"],
                         dispatch["request_id"], original["pipeline_id"])


def prepare(root, rid, *, evidence_sha256):
    """Read-only local preparation; output fixed script, never send it."""
    _require(not h.has_retirement(root, rid) and not path(root, rid).exists()
             and not path(root, rid).is_symlink(), "historical request is already reconciled or retired")
    directory, base, digest = _base(root, rid)
    _require(digest == evidence_sha256, "historical evidence changed since review")
    dispatch, original, _, _ = _original(directory, _state(directory, rid), base)
    code = _script(dispatch, original)
    _require(_base(root, rid)[2] == digest and not path(root, rid).exists()
             and not path(root, rid).is_symlink(), "historical evidence changed during preparation")
    return {"request_id": rid, "original_command_id": dispatch["command_id"],
            "target": dispatch["binding"]["target"], "script": code, "script_sha256": _sha(code),
            "base_evidence_sha256": digest}


def _aws(target):
    import boto3
    session = boto3.Session(region_name=target["region"])
    _require(session.client("sts").get_caller_identity()["Account"] == target["account_id"],
             "AWS account differs from frozen compiler target")
    return session.client("ssm")


def _read_aws(client, dispatch, prior, command_id, expected_script_sha):
    target = dispatch["binding"]["target"]
    # Only provider reads, no send or cancellation capability is used.
    commands = client.list_commands(CommandId=command_id)["Commands"]
    _require(type(commands) is list and len(commands) == 1, "inspection command is unavailable")
    command = commands[0]
    scripts = command.get("Parameters", {}).get("commands")
    _require(command.get("CommandId") == command_id
             and command.get("DocumentName") == "AWS-RunShellScript"
             and command.get("InstanceIds") == [target["instance_id"]]
             and not command.get("Targets")
             and type(scripts) is list and len(scripts) == 1 and isinstance(scripts[0], str)
             and _sha(scripts[0]) == expected_script_sha,
             "authenticated inspection command, selected Host or reviewed script differs")
    def read(cid):
        return _invocation(client.get_command_invocation(
            CommandId=cid, InstanceId=target["instance_id"]), cid, target["instance_id"])
    return read(prior["inspection_command_id"]), read(command_id)


def reconcile(root, rid, *, evidence_sha256, inspection_command_id,
              review_reference, confirm_release, reviewed_script_sha256=None, client_factory=_aws):
    """Append a separate reviewed release receipt, never a producer result."""
    from .ledger import dispatcher_lock, request_lock, utc_now
    h._identity(rid)
    _require(_hash(evidence_sha256) and isinstance(inspection_command_id, str)
             and COMMAND.fullmatch(inspection_command_id)
             and isinstance(review_reference, str) and h._REFERENCE.fullmatch(review_reference)
             and confirm_release is True
             and (reviewed_script_sha256 is None or _hash(reviewed_script_sha256)),
             "requires exact historical evidence, inspection CommandId and release review")
    with dispatcher_lock(root) as root:
        _require(rid in h.request_ids(root) and not h.has_retirement(root, rid),
                 "historical request absent or retired")
        with request_lock(root, rid):
            directory, base, digest = _base(root, rid)
            _require(digest == evidence_sha256, "historical evidence changed since review")
            state = _state(directory, rid)
            dispatch, original, prior, _ = _original(directory, state, base)
            fixed = _sha(_script(dispatch, original))
            script_sha = reviewed_script_sha256 or fixed
            script_origin = "fixed-reader" if script_sha == fixed else "independently-reviewed-read-only"
            destination = path(root, rid)
            if destination.exists() or destination.is_symlink():
                existing = h._json(destination)
                _verify_receipt(existing, directory, state, base, digest)
                _require(existing["newer"]["CommandId"] == inspection_command_id
                         and existing["review_reference"] == review_reference
                         and existing["script_sha256"] == script_sha,
                         "release reconciliation already bound to another inspection or review")
                h._fsync_directory(destination.parent)
                return verify(root, rid)
            _require(inspection_command_id not in {dispatch["command_id"], prior["inspection_command_id"]},
                     "new inspection CommandId is not distinct")
            previous, newer = _read_aws(client_factory(dispatch["binding"]["target"]), dispatch,
                                        prior, inspection_command_id, script_sha)
            receipt = {"schema": SCHEMA, "request_id": rid, "original_command_id": dispatch["command_id"],
                       "binding_sha256": dispatch["binding_sha256"], "base_evidence_sha256": digest,
                       "target": dispatch["binding"]["target"], "review_reference": review_reference,
                       "recorded_at": utc_now(), "outcome": "released", "previous": previous,
                       "newer": newer, "script_sha256": script_sha, "script_origin": script_origin}
            result = _verify_receipt(receipt, directory, state, base, digest)
            _require(_base(root, rid)[2] == digest and not destination.exists()
                     and not destination.is_symlink(), "historical evidence changed during inspection")
            destination.parent.mkdir(mode=0o700, exist_ok=True)
            h._fsync_directory(root)
            save(destination, receipt)
            return result
