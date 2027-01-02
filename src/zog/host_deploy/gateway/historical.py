"""Offline, non-executing inspection and durable retirement of gateway requests."""

import hashlib
import json
import os
from pathlib import Path
import re
import stat

from ..workspace import save
from . import protocol


# Exact historical protocol at accepted PR64 (1ed57d4e23e1ff2d044b75e2eb3d98c016375386).
# This validator is deliberately not reachable from request admission.
_HISTORICAL_OPERATIONS = {"toolchain.submit", "toolchain.inspect", "toolchain.resume"}
_HISTORICAL_TASKS = protocol.BUILD_TASKS | {
    "graphics-fonts-image-v1", "graphics-xcb-core-image-v1", "graphics-x11-core-image-v1",
}
_ID = re.compile(r"[0-9a-f]{32}")
_DIGEST = re.compile(r"[0-9a-f]{64}")
_REFERENCE = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.:/-]{0,199}")
_TERMINAL = {"completed", "failed", "timed_out", "cancelled"}
_RETIREMENTS = {"obsolete_candidate": "obsolete", "completed": "obsolete",
                "lock_only_candidate": "lock_only_non_request"}
_PROJECT_CLAIMS = {"host-deploy-project-current-legacy-receipt-v1",
                   "host-deploy-project-current-normalized-receipt-v1"}
_DIRECT_OBSERVATION = "host-deploy-direct-ssm-observation-v1"
_PROJECT_OBSERVATION = "host-deploy-project-current-observation-v1"
_SSM_TERMINAL = {"Failed": "failed", "TimedOut": "timed_out", "Cancelled": "cancelled"}
_SSM_PENDING = {"Pending", "InProgress", "Delayed", "Cancelling", "InvocationDoesNotExist"}
_EARLY_REQUEST_ERROR_FIELDS = {"status", "pipeline_id", "source_revision", "recipe_identity",
                               "selected_generation", "terminal_outcome", "failure",
                               "allowed_next_operations"}
_BASIC = {"state.json", "transport.json", "admission.json"}
_EXECUTION = {"dispatch.json", "runtime-preflight.json", "dispatch-observation.json",
              "remote-result.json", "generic-pipeline.json", "original-ssm-receipt-claim.json"}


def _historical_request(value):
    operation = value.get("operation") if isinstance(value, dict) else None
    if operation not in protocol.OPERATIONS | _HISTORICAL_OPERATIONS:
        raise protocol.RequestProtocolError("unrecognized historical operation")
    fields = {"schema", "request_id", "workspace_id", "operation", "origin", "parameters"}
    if operation == "toolchain.submit" or (operation == "build.submit" and "source" in value):
        fields.add("source")
    protocol._exact(value, fields, "historical request")
    if type(value["schema"]) is not int or value["schema"] != 1:
        raise protocol.RequestProtocolError("unrecognized historical schema")
    protocol._hex_identity(value["request_id"], "request_id")
    protocol._hex_identity(value["workspace_id"], "workspace_id")
    protocol._origin(value["origin"])
    params = value["parameters"]
    if operation in {"build.submit", "toolchain.submit"}:
        protocol._exact(params, {"lane", "task"}, "historical parameters")
        protocol._lane(params["lane"])
        tasks = (_HISTORICAL_TASKS if operation == "build.submit"
                 else {"self-hosted-c-cxx-toolchain-v1"})
        if params["task"] not in tasks:
            raise protocol.RequestProtocolError("unrecognized historical task")
    elif operation in {"toolchain.inspect", "toolchain.resume"}:
        protocol._exact(params, {"lane", "operation_id"}, "historical parameters")
        protocol._lane(params["lane"])
        protocol._hex_identity(params["operation_id"], "operation_id")
    else:
        protocol._parameters(operation, params)
    if "source" in fields:
        protocol._source(value["source"])
    if len(protocol.canonical_bytes(value)) > protocol.MAXIMUM_REQUEST_BYTES:
        raise protocol.RequestProtocolError("historical request exceeds size limit")
    return value


def _identity(request_id):
    if not isinstance(request_id, str) or not _ID.fullmatch(request_id):
        raise ValueError("invalid request identity")
    return request_id


def _directory(root, name):
    path = Path(root) / name
    if path.is_symlink() or (path.exists() and not path.is_dir()):
        raise ValueError(f"unsafe gateway {name} directory")
    return path


def retirement_path(root, request_id):
    return _directory(root, "retired-requests") / (_identity(request_id) + ".json")


def supersession_path(root, request_id):
    return _directory(root, "retirement-supersessions") / (_identity(request_id) + ".json")


def has_retirement(root, request_id):
    # A missing predecessor must not make a superseded identity executable.
    return any(path.exists() or path.is_symlink() for path in (
        retirement_path(root, request_id), supersession_path(root, request_id)))


def request_ids(root, *, strict=False):
    requests = _directory(root, "requests")
    ids = []
    if requests.exists():
        for path in sorted(requests.iterdir()):
            if not _ID.fullmatch(path.name):
                if strict:
                    raise ValueError("unsafe gateway request directory")
                continue
            if path.is_symlink() or not path.is_dir():
                raise ValueError("unsafe gateway request directory: " + path.name)
            ids.append(path.name)
    retired = _directory(root, "retired-requests")
    if retired.exists():
        for path in retired.iterdir():
            # Atomic-save staging files never constitute retirement.
            if path.name.startswith("."):
                continue
            if (not path.name.endswith(".json") or path.stem not in ids
                    or path.is_symlink() or not path.is_file()):
                raise ValueError("invalid or orphaned gateway retirement receipt")
    supersessions = _directory(root, "retirement-supersessions")
    if supersessions.exists():
        for path in supersessions.iterdir():
            if path.name.startswith("."):
                continue
            if (not path.name.endswith(".json") or path.stem not in ids
                    or path.is_symlink() or not path.is_file()
                    or not retirement_path(root, path.stem).is_file()):
                raise ValueError("invalid or orphaned gateway retirement supersession")
    # Reconciliation receipts are independent of retirement tombstones.
    # A staged write is not authoritative; canonical orphan receipts refuse.
    releases = _directory(root, "historical-project-releases")
    if releases.exists():
        for path in releases.iterdir():
            if path.name.startswith("."):
                continue
            if (not path.name.endswith(".json") or path.stem not in ids
                    or path.is_symlink() or not path.is_file()):
                raise ValueError("invalid or orphaned Project release receipt")
    return ids


def _snapshot(root, request_id):
    directory = _directory(root, "requests") / _identity(request_id)
    if directory.is_symlink() or not directory.is_dir():
        raise ValueError("missing or unsafe historical request directory")
    files = []
    state_present = (directory / "state.json").exists() or (directory / "state.json").is_symlink()
    def measure(path, name):
        info = path.lstat()
        if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
            raise ValueError("unsafe historical request evidence entry")
        if state_present and name == "request.lock" and info.st_size == 0:
            return
        digest = hashlib.sha256()
        with path.open("rb") as stream:
            for chunk in iter(lambda: stream.read(1024 * 1024), b""):
                digest.update(chunk)
        files.append({"path": name, "kind": "file", "size": info.st_size,
                      "sha256": digest.hexdigest()})
    def walk(base):
        for path in sorted(base.iterdir()):
            name = path.relative_to(directory).as_posix()
            if stat.S_ISDIR(path.lstat().st_mode):
                files.append({"path": name, "kind": "directory"})
                walk(path)
            else:
                measure(path, name)
    walk(directory)
    # PR64 deliberately kept send intent and original CommandId outside the
    # editable journal. A surviving intent cannot become an unstarted request.
    intents = _directory(root, "generic-operation-send-intents")
    if intents.exists():
        for path in sorted(intents.iterdir()):
            if path.name.startswith(request_id + "--"):
                measure(path, "gateway/" + intents.name + "/" + path.name)
    try:
        request = _json(directory / "state.json")["request"]
        params = request["parameters"]
        lane, task = params.get("lane"), params.get("task")
        candidate = (isinstance(task, str) and task in _HISTORICAL_TASKS - protocol.BUILD_TASKS
                     and isinstance(lane, str) and protocol._LANE.fullmatch(lane))
    except (OSError, TypeError, KeyError, AttributeError, ValueError):
        candidate = False  # unrecognized state remains uncertain below
    if candidate:
        stages = _directory(root, "graphical-stage-once")
        path = stages / (lane + "--" + task + ".json")
        if path.exists() or path.is_symlink():
            try:
                owner = _json(path)["request_id"]
            except (OSError, TypeError, KeyError, AttributeError, ValueError):
                owner = None
            if not isinstance(owner, str) or not _ID.fullmatch(owner) or owner == request_id:
                measure(path, "gateway/" + stages.name + "/" + path.name)
    if not state_present:
        # A lock-only directory supplies no lane/task with which to select an
        # external stage reservation. Check the retained owners by identity.
        stages = _directory(root, "graphical-stage-once")
        if stages.exists():
            for path in sorted(stages.iterdir()):
                if path.name == ".lock":
                    continue
                try:
                    owner = _json(path)["request_id"]
                except (OSError, TypeError, KeyError, AttributeError, ValueError):
                    owner = None
                if not isinstance(owner, str) or not _ID.fullmatch(owner) or owner == request_id:
                    measure(path, "gateway/" + stages.name + "/" + path.name)
    # Include the original append-only release proof in any later retirement
    # evidence; pre-publication staging outside the request is not evidence.
    release = _directory(root, "historical-project-releases") / (request_id + ".json")
    if release.exists() or release.is_symlink():
        measure(release, "gateway/historical-project-releases/" + release.name)
    manifest = files if state_present else {"request_id": request_id, "evidence": files}
    return directory, files, hashlib.sha256(protocol.canonical_bytes(manifest)).hexdigest()


def _json(path):
    if path.is_symlink() or not path.is_file() or path.stat().st_size > 8 * 1024 * 1024:
        raise ValueError("missing, unsafe or oversized JSON evidence")
    return json.loads(path.read_text(), object_pairs_hook=protocol._pairs)


def _shape(request):
    if not isinstance(request, dict):
        return {}
    known = {"schema", "operation", "request_id", "workspace_id", "origin", "parameters", "source"}
    return {"known_fields": sorted(set(request) & known),
            "unknown_field_count": len(set(request) - known)}


def _matches_external_intents(root, external, state, dispatch, steps):
    binding = dispatch["binding"]
    intents = {name for name in external if name.startswith("gateway/generic-operation-send-intents/")}
    remaining = set(external)
    if intents:
        for step in steps:
            prefix = ("gateway/generic-operation-send-intents/" + state["request_id"]
                      + "--" + step["operation_id"])
            intent_name, command_name = prefix + ".json", prefix + ".command.json"
            if not {intent_name, command_name} <= remaining:
                return False
            intention = _json(root / intent_name.removeprefix("gateway/"))
            command = _json(root / command_name.removeprefix("gateway/"))
            expected = {
                "schema": "host-deploy-generic-operation-send-once-v1",
                "request_id": state["request_id"], "operation_id": step["operation_id"],
                "stage": step["name"], "ordinal": step["ordinal"],
                "remote_request_sha256": step["request_sha256"],
                "binding_sha256": dispatch["binding_sha256"],
                "task_catalogue_sha256": binding["task_catalogue_identity"],
                "source": binding["source"], "lane": binding["lane"],
                "target": binding["target"], "monthly_pin_identity": binding["monthly_pin_identity"],
                "task": binding["task"],
            }
            if intention != expected or command != {
                "schema": "host-deploy-generic-original-ssm-command-v1",
                "send_intent_sha256": hashlib.sha256(protocol.canonical_bytes(expected)).hexdigest(),
                "operation_id": step["operation_id"], "command_id": step["command_id"],
            }:
                return False
            remaining -= {intent_name, command_name}
    for name in list(remaining):
        if not name.startswith("gateway/graphical-stage-once/"):
            return False
        reservation = _json(root / name.removeprefix("gateway/"))
        if reservation != {
            "schema": "host-deploy-graphical-stage-once-v1", "request_id": state["request_id"],
            "task": state["request"]["parameters"]["task"], "lane": binding["lane"],
            "catalogue_sha256": binding["task_catalogue_identity"],
        }:
            return False
        remaining.remove(name)
    return not remaining


def _validate_generic_receipt(binding, step):
    # PR64 schema-4 Project-current receipts only establish an outcome when
    # normalized transmitted bytes and the resolved request are bound.
    from .generic_pipeline import _stage_binding
    from .image_build_execution import parse_receipt
    receipt = step["result"]
    if binding["schema"] != 4:
        return parse_receipt(json.dumps(receipt), _stage_binding(binding, step))
    remote = step["request"]
    result = receipt["result"]
    source = result["source_evidence"]
    revision = result["source_revision"]
    required_result = {"schema", "operation_id", "operation_type", "source_repository",
                       "source_revision", "pipeline_id", "status", "terminal_outcome",
                       "failure", "uncertainty", "allowed_next_operations", "missing_evidence_count"}
    optional_result = {"recipe_identity", "artifacts", "selected_generation", "attempt_ids",
                       "controller_jobs", "predecessor", "reconciliation_required", "source_evidence"}
    if (not required_result <= set(result) or set(result) - required_result - optional_result
            or result["status"] not in {"completed", "failed", "pending", "released"}
            or type(result["uncertainty"]) is not bool
            or type(result["missing_evidence_count"]) is not int
            or not 0 <= result["missing_evidence_count"] <= 1_000_000
            or not isinstance(result["allowed_next_operations"], list)
            or len(result["allowed_next_operations"]) > 32
            or set(receipt) != {"schema", "request_id", "remote_request_sha256", "result_sha256",
                         "result_bytes", "result", "result_representation"}
            or receipt["schema"] != "host-deploy-image-build-receipt-v1"
            or receipt["result_representation"] != "normalized-summary-v1"
            or receipt["request_id"] != step["operation_id"]
            or receipt["remote_request_sha256"] != step["request_sha256"]
            or result["schema"] != "image-build-remote-result-v1"
            or result["operation_id"] != step["operation_id"]
            or result["operation_type"] != remote["operation"]
            or result["source_repository"] != remote["source"]["repository"]
            or not isinstance(revision, str) or not re.fullmatch(r"[a-f0-9]{40}", revision)):
        raise ValueError("historical Project receipt identity differs")
    reviewed = dict(remote, source=dict(remote["source"], revision=revision))
    if source != {"schema": "host-deploy-project-current-source-v1",
                  "repository": remote["source"]["repository"], "revision": revision,
                  "request_sha256": hashlib.sha256(protocol.canonical_bytes(reviewed) + b"\n").hexdigest()}:
        raise ValueError("historical resolved request binding differs")
    data = protocol.canonical_bytes(result)
    if (receipt["result_bytes"] != len(data) or not 0 < len(data) <= 128 * 1024
            or receipt["result_sha256"] != hashlib.sha256(data).hexdigest()
            or result.get("reconciliation_required") is True):
        raise ValueError("historical normalized result evidence differs or requires reconciliation")
    return receipt


def _ssm_status(value, command_id):
    """Read only the PR64 direct or PR64/PR76 ordinary SSM observation."""
    if not isinstance(value, dict):
        raise ValueError("invalid SSM observation")
    if value.get("schema") == _DIRECT_OBSERVATION:
        if set(value) != {"schema", "command_id", "status"} or value["command_id"] != command_id:
            raise ValueError("direct SSM observation identity differs")
    elif (not {"status"} <= set(value)
          or set(value) - {"status", "status_details", "response_code", "stderr_tail"}
          or ("status_details" in value and (not isinstance(value["status_details"], str)
                                              or len(value["status_details"]) > 128))
          or ("stderr_tail" in value and (not isinstance(value["stderr_tail"], str)
                                          or len(value["stderr_tail"]) > 2000))
          or ("response_code" in value and type(value["response_code"]) is not int)):
        raise ValueError("invalid SSM observation fields")
    status = value["status"]
    if status not in _SSM_PENDING | set(_SSM_TERMINAL) | {"Success"}:
        raise ValueError("unknown SSM observation status")
    if status == "Success" and value.get("response_code", 0) != 0:
        raise ValueError("successful transport has conflicting response code")
    return status


def _producer(value, request_id, *, readback=False):
    fields = {"request_id", "source_revision", "pipeline_id", "status", "uncertainty"}
    if readback:
        fields.add("evidence_sha256")
    if (set(value) != fields or value["request_id"] != request_id
            or not isinstance(value["source_revision"], str)
            or not re.fullmatch(r"[0-9a-f]{40}", value["source_revision"])
            or (value["pipeline_id"] is not None and
                (not isinstance(value["pipeline_id"], str) or not _ID.fullmatch(value["pipeline_id"])))
            or value["status"] not in {"pending", "completed", "failed", "released"}
            or type(value["uncertainty"]) is not bool
            or (readback and (not isinstance(value["evidence_sha256"], str)
                              or not _DIGEST.fullmatch(value["evidence_sha256"])))):
        raise ValueError("historical producer identity differs")
    return value


def _project_claim(value, dispatch, *, historical=False):
    # Same binding checks as accepted PR64's _validate_project_claim. A
    # provisional legacy claim is not a verified raw producer result.
    binding = dispatch["binding"]
    schema = value["schema"]
    fields = {"schema", "request_id", "command_id", "compiler_instance_id",
              "remote_request_sha256", "source_repository", "source_revision", "pipeline_id",
              "producer_status", "result_sha256", "result_bytes", "receipt_sha256",
              "raw_result_digest_verified", "selected_project_observation_required", "producer"}
    if schema == "host-deploy-project-current-legacy-receipt-v1":
        fields |= {"declared_result_sha256", "declared_result_bytes", "compilation_authorized"}
    if historical and "receipt_sha256" not in value:
        fields.remove("receipt_sha256")
    if (set(value) != fields or binding.get("schema") != 4 or schema not in _PROJECT_CLAIMS
            or value["request_id"] != dispatch["request_id"]
            or value["command_id"] != dispatch["command_id"]
            or value["compiler_instance_id"] != binding["target"]["instance_id"]
            or value["remote_request_sha256"] != binding["remote_request_sha256"]
            or value["source_repository"] != binding["remote_request"]["source"]["repository"]
            or type(value["result_bytes"]) is not int or not 1 <= value["result_bytes"] <= 131072
            or not isinstance(value["result_sha256"], str) or not _DIGEST.fullmatch(value["result_sha256"])
            or value["raw_result_digest_verified"] is not
                (schema == "host-deploy-project-current-normalized-receipt-v1")
            or value["selected_project_observation_required"] is not True):
        raise ValueError("original Project claim does not match dispatch")
    producer = _producer(value["producer"], dispatch["request_id"])
    if (producer["source_revision"] != value["source_revision"]
            or producer["pipeline_id"] != value["pipeline_id"]
            or producer["status"] != value["producer_status"]):
        raise ValueError("original Project claim producer differs")
    if schema == "host-deploy-project-current-legacy-receipt-v1" and (
            value["declared_result_sha256"] != value["result_sha256"]
            or value["declared_result_bytes"] != value["result_bytes"]
            or value["compilation_authorized"] is not False):
        raise ValueError("legacy Project claim differs")
    if not historical or "receipt_sha256" in value:
        if not isinstance(value["receipt_sha256"], str) or not _DIGEST.fullmatch(value["receipt_sha256"]):
            raise ValueError("original Project receipt digest differs")
    return producer


def _compatible_producer(original, later):
    # An original receipt with no pipeline may be refined by a later
    # protected readback. A terminal original outcome cannot be reversed.
    if (original["request_id"] != later["request_id"]
            or original["source_revision"] != later["source_revision"]
            or (original["pipeline_id"] is not None and original["pipeline_id"] != later["pipeline_id"])
            or (original["status"] != "pending" and not original["uncertainty"]
                and original["status"] != later["status"])):
        raise ValueError("retained Project producer identity or outcome differs")


def _project_readback(result, dispatch, completion):
    binding = dispatch["binding"]
    evidence = result["evidence"]
    evidence_sha = hashlib.sha256(protocol.canonical_bytes(
        {key: value for key, value in evidence.items() if key != "evidence_sha256"})).hexdigest()
    if (set(result) != {"schema", "command_id", "inspection_command_id", "compiler_instance_id",
                        "project_root", "project_owner_uid", "source_revision", "pipeline_id",
                        "pipeline_status", "attempt_ids", "producer_status", "terminal_outcome",
                        "terminal_confirmed", "evidence"}
            or binding.get("schema") != 4
            or result["schema"] != _PROJECT_OBSERVATION
            or result["command_id"] != dispatch["command_id"]
            or not isinstance(result["inspection_command_id"], str)
            or not result["inspection_command_id"] or result["inspection_command_id"] == dispatch["command_id"]
            or result["compiler_instance_id"] != binding["target"]["instance_id"]
            or result["project_root"] != binding["project_root"]
            or type(result["project_owner_uid"]) is not int or result["project_owner_uid"] != 24201  # accepted PR64 selected compiler Project owner
            or result["terminal_confirmed"] is not True
            or evidence["evidence_sha256"] != evidence_sha
            or not isinstance(evidence.get("request_sha256"), str)
            or not _DIGEST.fullmatch(evidence["request_sha256"])
            or (result["pipeline_id"] is not None and
                (not isinstance(evidence.get("pipeline_sha256"), str)
                 or not _DIGEST.fullmatch(evidence["pipeline_sha256"])))
            or (result["pipeline_id"] is None and evidence.get("pipeline_sha256") is not None)):
        raise ValueError("historical protected Project readback differs")
    if completion == "completed":
        if (result["producer_status"] != "completed" or result["terminal_outcome"] != "success"
                or result["pipeline_status"] != "complete" or not isinstance(result["attempt_ids"], list)
                or not result["attempt_ids"] or not isinstance(evidence.get("attempt_statuses"), dict)
                or set(evidence["attempt_statuses"]) != set(result["attempt_ids"])):
            raise ValueError("protected Project completion differs")
    elif completion == "failed":
        if (result["producer_status"] != "failed" or not isinstance(result["terminal_outcome"], str)
                or not result["terminal_outcome"] or result["pipeline_status"] != "pending"
                or not isinstance(evidence.get("result_sha256"), str)
                or not _DIGEST.fullmatch(evidence["result_sha256"])):
            raise ValueError("protected Project failure differs")
    else:
        raise ValueError("unsupported protected Project outcome")
    return _producer({"request_id": dispatch["request_id"], "source_revision": result["source_revision"],
                      "pipeline_id": result["pipeline_id"], "status": result["producer_status"],
                      "uncertainty": False, "evidence_sha256": evidence_sha},
                     dispatch["request_id"], readback=True)


def _historical_terminal_pipeline_failure(result):
    """Validate the accepted image-build _evidence() terminal failure shape.

    The authenticated original SSM receipt binds the producer operation and
    pipeline; the evidence locator must belong to an attempt named by that
    same result. A checksum alone cannot establish a terminal failure.
    """
    failure = result.get("failure")
    if type(failure) is not dict or len(protocol.canonical_bytes(failure)) > 4096:
        return False
    kind = failure.get("kind")
    common = {"kind", "exit_code", "journal_reference",
              "process_cleanup_complete", "locator"}
    if kind == "command-exit":
        if set(failure) != common or result.get("terminal_outcome") != "nonzero-exit":
            return False
    elif kind == "controller-outcome":
        if set(failure) != common | {"outcome", "job_id", "signal"}:
            return False
        outcome = failure["outcome"]
        job = failure["job_id"]
        if (outcome not in ("nonzero-exit", "signal", "timeout", "fault", "cancelled")
                or result.get("terminal_outcome") != outcome
                or type(job) is not str or not 1 <= len(job) <= 128
                or any(ord(c) < 33 or ord(c) == 127 for c in job)):
            return False
        signal = failure["signal"]
        if signal is not None and (type(signal) is not int or signal <= 0):
            return False
        if outcome == "signal" and signal is None:
            return False
    else:
        return False
    if failure["process_cleanup_complete"] is not True:
        return False
    exit_code = failure["exit_code"]
    if exit_code is not None and type(exit_code) is not int:
        return False
    if (result.get("terminal_outcome") == "nonzero-exit"
            and (type(exit_code) is not int or exit_code == 0)):
        return False
    journal = failure["journal_reference"]
    if journal is not None and (type(journal) is not str
                                or not 1 <= len(journal) <= 2048
                                or any(ord(c) < 32 or ord(c) == 127 for c in journal)):
        return False
    locator = failure["locator"]
    if (type(locator) is not str or not 1 <= len(locator) <= 2048
            or any(ord(c) < 32 or ord(c) == 127 for c in locator)
            or "\\" in locator):
        return False
    parts = locator.split("/")
    attempts = result.get("attempt_ids")
    suffix = ".execution.json" if kind == "command-exit" else ".observation.json"
    if (len(parts) < 4 or parts[:2] != ["image-build", "attempts"]
            or any(part in ("", ".", "..") for part in parts)
            or not parts[-1].endswith(suffix)
            or type(attempts) is not list or not 1 <= len(attempts) <= 24
            or any(type(item) is not str or not item or "/" in item
                   or item in (".", "..") for item in attempts)
            or parts[2] not in attempts):
        return False
    return True



def _normalized_project_terminal(result):
    """Only the terminal branches of accepted PR64's Project-current classifier."""
    if (result.get("operation_type") != "pipeline.submit"
            or result.get("uncertainty") is not False
            or result.get("reconciliation_required") is not False
            or result.get("missing_evidence_count") != 0):
        return None
    status, outcome = result["status"], result.get("terminal_outcome")
    owned = isinstance(result["pipeline_id"], str) and _ID.fullmatch(result["pipeline_id"])
    if status == "completed":
        return "completed" if owned and outcome == "success" and result.get("failure") is None else None
    if status == "failed":
        if owned:
            return "failed" if _historical_terminal_pipeline_failure(result) else None
        failure = result.get("failure")
        if (result["pipeline_id"] is None and isinstance(failure, dict)
                and isinstance(failure.get("type"), str) and failure["type"]
                and isinstance(failure.get("reason"), str) and failure["reason"]
                and "kind" not in failure and outcome in (None, "failed", "request-error")):
            return "failed"
    if status == "released" and owned and outcome == "released":
        return "cancelled"
    return None


def _verified_early_request_error(result, dispatch, completion):
    """Verify the original full-result digest, not just the reduced summary.

    Host-deploy b3532a21c5d4100cc2adb99a0f58a866d3eada03
    gateway/project_current.py (259-272) retained eight fields but hashed the
    complete canonical producer result. Image-build d78dfb74b8ce51f6160877edeb01343bd00759be
    remote_operations.py (1057-1093, 1885-1895) has exactly one request-error
    constructor. Only that pinned result shape is recoverable from a projection.
    A digest/size mismatch leaves the omitted fields unknown; never silently
    default uncertainty, invent a release, or persist the candidate preimage.
    """
    observed = result["result"]
    remote = dispatch["binding"]["remote_request"]
    if (not isinstance(observed, dict) or set(observed) != _EARLY_REQUEST_ERROR_FIELDS
            or completion != "completed"
            or observed["source_revision"] != "d78dfb74b8ce51f6160877edeb01343bd00759be"
            or observed["status"] != "failed" or observed["terminal_outcome"] != "request-error"
            or observed["pipeline_id"] is not None or observed["recipe_identity"] is not None
            or observed["selected_generation"] is not None or observed["allowed_next_operations"] != []
            or set(remote) != {"schema", "operation_id", "operation", "source", "arguments"}
            or remote["schema"] != "image-build-remote-operation-v1"
            or remote["operation_id"] != dispatch["request_id"]
            or remote["operation"] != "pipeline.submit"
            or remote["source"] != {"repository": "zog144/image-build"}
            or remote["arguments"] != {"mode": "image",
                "targets": ["libpng-final", "freetype-final", "fontconfig-final"]}):
        raise ValueError("unrecognized legacy producer summary")
    # The early sender authenticated the exact frozen request template, not
    # merely two matching digest claims in separately sealed envelopes.
    if hashlib.sha256(protocol.canonical_bytes(remote)).hexdigest() != dispatch["binding"]["remote_request_sha256"]:
        raise ValueError("early request-error frozen request template digest differs")
    failure = observed["failure"]
    if (not isinstance(failure, dict) or set(failure) != {"type", "reason"}
            or any(type(failure[k]) is not str or not failure[k] for k in ("type", "reason"))):
        raise ValueError("early request-error failure shape differs")
    # The full constructor includes the following fields. Verify them by
    # comparing its candidate preimage of the ORIGINAL retained raw digest.
    # None of these inferred candidate values is used unless both checks pass.
    candidate = {
        **observed,
        "schema": "image-build-remote-result-v1",
        "operation_id": remote["operation_id"],
        "operation_type": remote["operation"],
        "source_repository": remote["source"]["repository"],
        "attempt_ids": [],
        "package": None,
        "stage": None,
        "phase": None,
        "controller_jobs": [],
        "log_locators": [],
        "artifacts": {},
        "provenance": {},
        "uncertainty": False,
        "missing_evidence": [],
        "predecessor": None,
    }
    encoded = json.dumps(candidate, sort_keys=True, separators=(",", ":")).encode()
    if (len(encoded) != result["result_bytes"]
            or hashlib.sha256(encoded).hexdigest() != result["result_sha256"]):
        raise ValueError("early request-error full result digest or size differs")
    # The exact producer schema has no reconciliation_required member; the
    # accepted PR64 normalizer derives it from uncertainty and missing evidence.
    # This establishes a failed producer response, not a released pipeline.
    return candidate


def _retained_producer_receipt(result, dispatch, completion):
    binding = dispatch["binding"]
    expected = {"schema", "request_id", "remote_request_sha256", "result_sha256", "result_bytes", "result"}
    normalized = result.get("result_representation") == "normalized-summary-v1"
    if (set(result) != (expected | {"result_representation"} if normalized else expected)
            or result["schema"] != "host-deploy-image-build-receipt-v1"
            or result["request_id"] != dispatch["request_id"]
            or result["remote_request_sha256"] != binding["remote_request_sha256"]
            or not isinstance(result["result_sha256"], str) or not _DIGEST.fullmatch(result["result_sha256"])
            or type(result["result_bytes"]) is not int or not 1 <= result["result_bytes"] <= 131072):
        raise ValueError("historical producer receipt differs")
    observed = result["result"]
    if binding.get("schema") == 4:
        if normalized:
            _validate_generic_receipt(binding, {"result": result, "request": binding["remote_request"],
                                               "operation_id": dispatch["request_id"],
                                               "request_sha256": binding["remote_request_sha256"]})
            if _normalized_project_terminal(observed) != completion:
                raise ValueError("normalized Project producer terminal outcome is not established")
        else:
            # Earlier direct forwarding classified the call as completed
            # even when its returned producer status was failed. The usual
            # reduced summary does not permit reconstruction. The earlier,
            # exact request-error constructor is checked separately below.
            fields = {"status", "pipeline_id", "source_revision", "recipe_identity",
                      "selected_generation", "terminal_outcome", "failure",
                      "allowed_next_operations", "uncertainty", "attempt_ids", "reconciliation_required"}
            if binding["remote_request"]["source"] != {"repository": "zog144/image-build"}:
                raise ValueError("unrecognized legacy producer summary")
            if set(observed) != fields:
                observed = _verified_early_request_error(result, dispatch, completion)
    else:
        from .image_build_execution import parse_receipt
        parse_receipt(json.dumps(result), binding)
    producer = _producer({"request_id": dispatch["request_id"],
                          "source_revision": observed["source_revision"],
                          "pipeline_id": observed["pipeline_id"], "status": observed["status"],
                          "uncertainty": observed["uncertainty"]}, dispatch["request_id"])
    outcome = {"completed": "completed", "failed": "failed", "released": "cancelled"}.get(producer["status"])
    if (producer["uncertainty"] or observed.get("reconciliation_required") is True
            or outcome is None or (completion != outcome and not
                (binding.get("schema") == 4 and not normalized and completion == "completed"
                 and outcome == "failed") and not
                (completion == "timed_out" and outcome == "failed"
                 and observed.get("terminal_outcome") in {"timeout", "timed_out"}))):
        raise ValueError("retained producer result is unresolved or contradicts completion")
    return producer


def _check_project_inspections(directory, names, dispatch, readback, observation):
    """Reconcile any retained PR64 protected inspection triplets, not remote jobs."""
    inspection_names = {name for name in names if name.startswith("project-inspection-")}
    if not inspection_names:
        return
    if readback is None or dispatch["binding"].get("schema") != 4:
        raise ValueError("inspection evidence lacks terminal Project readback")
    matched = [re.fullmatch(r"project-inspection-([0-9]{4})\.(intent|command|done)\.json", name)
               for name in inspection_names]
    if not all(matched):
        raise ValueError("unknown protected inspection record")
    numbers = sorted({int(match[1]) for match in matched})
    if numbers != list(range(1, len(numbers) + 1)) or len(numbers) > 64:
        raise ValueError("invalid protected inspection history")
    binding = dispatch["binding"]
    successes, commands, operations = set(), set(), set()
    for number in numbers:
        prefix = f"project-inspection-{number:04d}"
        intent = _json(directory / (prefix + ".intent.json"))
        command = _json(directory / (prefix + ".command.json"))
        done = _json(directory / (prefix + ".done.json"))
        operation_id = intent["inspection_operation_id"]
        command_id = command["command_id"]
        if (set(intent) != {"schema", "request_id", "original_command_id", "target",
                            "project_root", "python_executable", "pipeline_id", "frozen_binding_sha256",
                            "script_sha256", "timeout_seconds", "inspection_operation_id"}
                or intent["schema"] != "host-deploy-protected-project-observation-intent-v1"
                or intent["request_id"] != dispatch["request_id"]
                or intent["original_command_id"] != dispatch["command_id"]
                or intent["target"] != {key: binding["target"][key] for key in ("instance_id", "region", "account_id")}
                or intent["project_root"] != binding["project_root"]
                or intent["python_executable"] != binding["python_executable"]
                or intent["pipeline_id"] not in (None, readback["pipeline_id"])
                or intent["frozen_binding_sha256"] != dispatch["binding_sha256"]
                or not isinstance(intent["script_sha256"], str) or not _DIGEST.fullmatch(intent["script_sha256"])
                or intent["timeout_seconds"] != 120
                or not isinstance(operation_id, str) or not _ID.fullmatch(operation_id)
                or operation_id in operations or not isinstance(command_id, str)
                or not re.fullmatch(r"[A-Za-z0-9-]{1,128}", command_id)
                or command_id in commands or command_id == dispatch["command_id"]
                or command != {"schema": "host-deploy-protected-project-observation-command-v1",
                               "inspection_operation_id": operation_id, "command_id": command_id}
                or done != {"schema": "host-deploy-protected-project-observation-finished-v1",
                            "inspection_operation_id": operation_id, "command_id": command_id,
                            "status": done.get("status")}
                or done["status"] not in {"Success", "Failed", "Cancelled", "TimedOut"}):
            raise ValueError("protected inspection evidence is inconsistent or incomplete")
        operations.add(operation_id)
        commands.add(command_id)
        if done["status"] == "Success":
            successes.add(command_id)
    if (readback["inspection_command_id"] not in successes
            or (observation is not None and observation.get("status") == "reconciled-project"
                and observation["inspection_command_id"] not in successes)):
        raise ValueError("retained readback has no matching successful inspection")


def _reconcile_terminal_observation(directory, state, dispatch, names):
    """Validate present optional evidence; never write or poll the original command."""
    from .ledger import _detached_json
    completion = state["states"]["completion"]
    result = producer = claim = observation = None
    recorded_at = observed_at = None
    result_kind = None
    if "remote-result.json" in names:
        record = _json(directory / "remote-result.json")
        result, digest = _detached_json(record["result"], "remote result receipt")
        if (set(record) != {"schema", "request_id", "command_id", "result_sha256",
                            "completion", "recorded_at", "result"}
                or type(record["schema"]) is not int or record["schema"] != 1 or record["request_id"] != state["request_id"]
                or record["command_id"] != dispatch["command_id"]
                or record["completion"] != completion or record["result_sha256"] != digest):
            raise ValueError("terminal result does not match dispatch")
        recorded_at = protocol._timestamp(record["recorded_at"])
        if result.get("schema") == _PROJECT_OBSERVATION:
            producer = _project_readback(result, dispatch, completion)
            result_kind = "readback"
        elif result.get("schema") == "host-deploy-image-build-receipt-v1":
            producer = _retained_producer_receipt(result, dispatch, completion)
            result_kind = "producer"
        else:
            status = _ssm_status(result, dispatch["command_id"])
            if _SSM_TERMINAL.get(status) != completion:
                raise ValueError("transport-only result does not match terminal state")
            result_kind = "transport"
    if "original-ssm-receipt-claim.json" in names:
        retained = _json(directory / "original-ssm-receipt-claim.json")
        claim, digest = _detached_json(retained["claim"], "original SSM receipt claim")
        if (set(retained) != {"schema", "request_id", "command_id", "binding_sha256", "claim_sha256", "claim"}
                or type(retained["schema"]) is not int or retained["schema"] != 1 or retained["request_id"] != state["request_id"]
                or retained["command_id"] != dispatch["command_id"]
                or retained["binding_sha256"] != dispatch["binding_sha256"]
                or retained["claim_sha256"] != digest):
            raise ValueError("original SSM receipt claim identity or digest differs")
        _project_claim(claim, dispatch)
    if "dispatch-observation.json" in names:
        envelope = _json(directory / "dispatch-observation.json")
        if (set(envelope) != {"schema", "request_id", "command_id", "observed_at", "observation"}
                or type(envelope["schema"]) is not int or envelope["schema"] != 1 or envelope["request_id"] != state["request_id"]
                or envelope["command_id"] != dispatch["command_id"]
                or not isinstance(envelope["observation"], dict)):
            raise ValueError("dispatch observation request or CommandId differs")
        observed_at = protocol._timestamp(envelope["observed_at"])
        observation = envelope["observation"]
        if observation.get("schema") in _PROJECT_CLAIMS:
            _project_claim(observation, dispatch, historical=True)
            if claim is not None:
                expected = dict(claim)
                if "receipt_sha256" not in observation:
                    expected.pop("receipt_sha256")
                if observation != expected:
                    raise ValueError("retained original Project claims conflict")
            else:
                claim = observation
            if (result_kind == "readback" and (claim["producer"]["uncertainty"]
                    or claim["producer"]["status"] == "pending") and recorded_at <= observed_at):
                raise ValueError("provisional original observation has no later terminal readback")
        elif observation.get("status") == "reconciled-project":
            if (observation.get("schema") != _DIRECT_OBSERVATION or dispatch["binding"].get("schema") != 4
                    or observation["command_id"] != dispatch["command_id"]
                    or observation["compiler_instance_id"] != dispatch["binding"]["target"]["instance_id"]
                    or not isinstance(observation["inspection_command_id"], str)
                    or not observation["inspection_command_id"] or observation["inspection_command_id"] == dispatch["command_id"]
                    or set(observation) != {"schema", "command_id", "inspection_command_id",
                                            "compiler_instance_id", "status", "producer"}):
                raise ValueError("retained Project observation identity differs")
            prior = _producer(observation["producer"], dispatch["request_id"], readback=True)
            if claim is not None:
                _compatible_producer(claim["producer"], prior)
            if result_kind != "readback":
                raise ValueError("Project observation requires verified retained readback")
            _compatible_producer(prior, producer)
            if prior["uncertainty"] or prior["status"] == "pending":
                # Only later same-Project terminal evidence can supersede a
                # pending selected-Project readback, never a static SSM receipt.
                if recorded_at <= observed_at or result["inspection_command_id"] == observation["inspection_command_id"]:
                    raise ValueError("unresolved Project observation has no later terminal evidence")
            elif (prior != producer or result["inspection_command_id"] != observation["inspection_command_id"]):
                raise ValueError("terminal Project observation conflicts with readback")
        else:
            status = _ssm_status(observation, dispatch["command_id"])
            if status in _SSM_PENDING:
                if (result_kind is None or recorded_at <= observed_at
                        or (result_kind == "producer" and dispatch["binding"].get("schema") == 4
                            and result.get("result_representation") != "normalized-summary-v1")):
                    raise ValueError("nonterminal SSM observation has no later terminal evidence")
            elif status == "Success":
                if result_kind not in {"producer", "readback"}:
                    raise ValueError("successful transport does not establish producer completion")
            elif (result_kind == "producer" or
                  (result_kind != "readback" and _SSM_TERMINAL[status] != completion)):
                raise ValueError("terminal SSM observation contradicts retained result")
            elif result_kind == "readback" and recorded_at <= observed_at:
                raise ValueError("original transport failure has no later Project readback")
    if claim is not None:
        if producer is None:
            raise ValueError("original Project claim lacks terminal producer evidence")
        _compatible_producer(claim["producer"], producer)
        if result_kind == "producer":
            _, receipt_digest = _detached_json(result, "original SSM receipt")
            if (claim["raw_result_digest_verified"] is not True
                    or claim.get("receipt_sha256") != receipt_digest
                    or claim["result_sha256"] != result["result_sha256"]
                    or claim["result_bytes"] != result["result_bytes"]
                    or claim["producer"] != producer):
                raise ValueError("original Project claim and receipt differ or remain provisional")
        elif result_kind != "readback":
            raise ValueError("original Project claim is unresolved")
    if (result_kind == "producer" and dispatch["binding"].get("schema") == 4
            and "result_representation" not in result
            and set(result["result"]) == _EARLY_REQUEST_ERROR_FIELDS
            and observation != {"schema": _DIRECT_OBSERVATION,
                                "command_id": dispatch["command_id"], "status": "Success"}):
        raise ValueError("early request-error lacks original successful transport observation")
    # Check all optional inspection triplets before assigning terminal eligibility.
    _check_project_inspections(directory, names, dispatch,
                               result if result_kind == "readback" else None, observation)
    return result_kind, result


def _classify(directory, state, files):
    # A failed generic supervisor does not necessarily mean a remote build
    # is terminal (e.g. inspection budget exhausted). Do not infer it.
    from .ledger import _validate_dispatch_record, _detached_json
    names = {entry["path"] for entry in files}
    external = {name for name in names if name.startswith("gateway/")}
    local_names = names - external
    stages = state["states"]
    if "transport.json" in names:
        try:
            transport = _json(directory / "transport.json")
            if (transport["schema"] != 1 or transport["request_id"] != state["request_id"]
                    or transport["request_sha256"] != state["request_sha256"]
                    or not isinstance(transport["deliveries"], list)
                    or transport["acknowledgement"] not in {"pending", "delete_attempting", "acked", "delete_uncertain"}):
                raise ValueError("transport identity differs")
        except (OSError, ValueError, TypeError, KeyError, AttributeError):
            return "uncertain", "SQS transport evidence is inconsistent or unsupported"
    release_name = "gateway/historical-project-releases/" + state["request_id"] + ".json"
    if release_name in external:
        from .historical_project import verify
        try:
            proof = verify(directory.parents[1], state["request_id"])
            if proof["outcome"] != "released":
                raise ValueError("invalid release outcome")
        except (OSError, ValueError, TypeError, KeyError, AttributeError, RuntimeError):
            return "uncertain", "historical Project release reconciliation evidence differs or is incomplete"
        return "completed", "owned Project pipeline and attempts released; original producer pending; external confirmation required"
    if stages["dispatch"] == "not_started" and stages["completion"] == "not_started":
        if names <= _BASIC:
            return "obsolete_candidate", "no dispatch or execution evidence; owner must confirm obsolescence"
        return "uncertain", "unstarted snapshot has additional evidence"
    try:
        dispatch = _validate_dispatch_record(_json(directory / "dispatch.json"), state)
        if dispatch["phase"] in {"submitting", "submission_uncertain"}:
            return "uncertain", "submission intent lacks confirmed outcome"
        if "generic-pipeline.json" in names:
            from .generic_pipeline import _read
            generic = _read(directory, dispatch["binding"], state["request_id"])
            steps = generic["stages"]
            if local_names & {"dispatch-observation.json", "original-ssm-receipt-claim.json", "remote-result.json"}:
                # A generic journal has per-stage CommandIds, not a submitted
                # parent dispatch. PR64/76 observation writers require the
                # original submitted parent and cannot create these receipts.
                return "uncertain", "generic journal has conflicting parent dispatch evidence"
            if (dispatch["phase"] == "prepared" and stages["dispatch"] == "prepared"
                    and generic["phase"] in {"completed", "failed"} and steps
                    and [step["name"] for step in steps[:3]] == ["capabilities", "snapshot", "submit"]
                    and all(step["name"] == "inspect" for step in steps[3:])
                    and all(step["phase"] == "completed" and step["command_id"] for step in steps)
                    and steps[-1]["name"] in {"submit", "inspect"}
                    and local_names <= _BASIC | _EXECUTION):
                expected_ops = {"capabilities": "capabilities.inspect", "snapshot": "recipes.snapshot",
                                "submit": "pipeline.submit", "inspect": "pipeline.inspect"}
                for index, step in enumerate(steps):
                    if (step["request"]["operation"] != expected_ops[step["name"]]
                            or step["ordinal"] != sum(old["name"] == step["name"] for old in steps[:index])):
                        return "uncertain", "historical generic stage order or identity differs"
                    _validate_generic_receipt(dispatch["binding"], step)
                    observed = step["result"]["result"]
                    if observed["uncertainty"] is not False:
                        return "uncertain", "generic producer receipt indicates uncertainty"
                    if step["name"] in {"capabilities", "snapshot"} and observed["status"] != "completed":
                        return "uncertain", "generic prerequisite did not complete"
                    if step["name"] == "snapshot" and (
                            observed.get("recipe_identity") != generic["recipe_identity"]
                            or observed.get("artifacts", {}).get("recipe_snapshot") != generic["recipe_identity"]):
                        return "uncertain", "generic recipe identity differs"
                    if step["name"] in {"submit", "inspect"} and observed["pipeline_id"] != generic["pipeline_id"]:
                        return "uncertain", "generic pipeline identity differs"
                final = steps[-1]["result"]["result"]
                if (final["status"] not in {"completed", "failed", "released"}
                        or final["pipeline_id"] != generic["pipeline_id"]
                        or (generic["phase"] == "completed") != (final["status"] == "completed")):
                    return "uncertain", "generic producer terminal outcome differs"
                if (dispatch["binding"]["schema"] == 4
                        and not any(name.startswith("gateway/generic-operation-send-intents/") for name in external)):
                    return "uncertain", "historical Project-current original send intent is missing"
                if not _matches_external_intents(directory.parents[1], external, state, dispatch, steps):
                    return "uncertain", "historical send-once evidence differs or is incomplete"
                return "completed", "terminal generic producer receipt retained; external confirmation required"
            if (generic["phase"] == "uncertain" or generic["phase"] in {"failed", "completed"}
                    or any(step["phase"] in {"submitting", "uncertain"} for step in steps)):
                return "uncertain", "generic journal does not establish a terminal producer outcome"
            return "active", "generic operation has not completed"
        if (dispatch["phase"] == "submitted" and stages["dispatch"] == "submitted"
                and stages["completion"] in _TERMINAL
                and {name for name in local_names if not name.startswith("project-inspection-")}
                    <= _BASIC | _EXECUTION):
            if not _matches_external_intents(directory.parents[1], external, state, dispatch, []):
                return "uncertain", "separate historical send or reservation evidence requires reconciliation"
            try:
                _reconcile_terminal_observation(directory, state, dispatch, names)
            except (OSError, ValueError, TypeError, KeyError, AttributeError, RuntimeError):
                return "uncertain", "retained dispatch observation, result or original claim is inconsistent or unresolved"
            return "completed", "terminal ledger history and dispatch retained; external confirmation required"
        if stages["dispatch"] == "submission_uncertain" or stages["completion"] == "recovery_blocked":
            return "uncertain", "operation has unresolved recovery state"
        return "active", "dispatch is prepared or operation has not completed"
    except (OSError, ValueError, TypeError, KeyError, AttributeError, RuntimeError):
        return "uncertain", "execution evidence is missing, inconsistent or unsupported"


def _observe(root, request_id):
    directory, files, digest = _snapshot(root, request_id)
    result = {"request_id": request_id, "evidence_sha256": digest,
              "evidence": files, "schema": "unrecognized", "classification": "uncertain",
              "reason": "state is missing or does not match a recognized historical contract"}
    if files == [{"path": "request.lock", "kind": "file", "size": 0,
                  "sha256": hashlib.sha256(b"").hexdigest()}]:
        # Not an admitted request: no state, dispatch, result, or associated
        # external intent. Only a separately reviewed exclusion is possible.
        result["schema"] = "lock-only"
        result["classification"] = "lock_only_candidate"
        result["reason"] = "empty lock only; owner must confirm no request or outstanding operation"
    try:
        raw = _json(directory / "state.json")
        if isinstance(raw, dict):
            result["request_shape"] = _shape(raw.get("request"))
        try:
            state = protocol.validate_state(raw)
            result["schema"] = "current-v1"
        except (ValueError, TypeError, KeyError, AttributeError) as error:
            # Protocol errors contain fixed validation labels, not request values.
            result["current_schema_refusal"] = (str(error) if isinstance(error, protocol.RequestProtocolError)
                                                else "malformed current state")
            state = protocol._validate_state_with_request(raw, _historical_request)
            result["schema"] = "historical-pr64-v1"
            request = state["request"]
            differences = []
            if request["operation"] in _HISTORICAL_OPERATIONS:
                differences.append("retired_toolchain_operation")
            if request["operation"] == "build.submit":
                if "source" not in request:
                    differences.append("historical_source_omitted")
                if request["parameters"]["task"] not in protocol.BUILD_TASKS:
                    differences.append("retired_graphics_task")
            result["recognized_differences"] = differences
        if state["request_id"] != request_id:
            raise ValueError("state directory identity mismatch")
        result["states"] = state["states"]
        result["operation"] = state["request"]["operation"]
        result["classification"], result["reason"] = _classify(directory, state, files)
        if (result["classification"] == "completed"
                and any(item["path"] == "gateway/historical-project-releases/" + request_id + ".json"
                        for item in files)):
            from .historical_project import verify
            try:
                result["project_reconciliation"] = verify(root, request_id)
            except (OSError, ValueError, TypeError, KeyError, AttributeError, RuntimeError):
                result["classification"] = "uncertain"
                result["reason"] = "historical Project release reconciliation evidence differs"
    except (OSError, ValueError, TypeError, KeyError, AttributeError):
        pass
    if _snapshot(root, request_id)[2] != digest:
        raise ValueError("request evidence changed during inspection; retry under writer fence")
    return result


def verified_retirement(root, request_id):
    path = retirement_path(root, request_id)
    if not has_retirement(root, request_id):
        return None

    successor = supersession_path(root, request_id)
    if successor.exists() or successor.is_symlink():
        from .retirement_supersession import verify
        return verify(root, request_id)
    receipt = _json(path)
    if isinstance(receipt, dict) and type(receipt.get("schema")) is int and receipt["schema"] == 2:
        from .missing_receipt import verify
        return verify(root, request_id, receipt, _observe(root, request_id))
    if (not isinstance(receipt, dict) or set(receipt) != {
        "schema", "request_id", "evidence_sha256", "review_reference", "retired_at",
        "disposition", "prior_classification"
    } or type(receipt["schema"]) is not int or receipt["schema"] != 1
            or receipt["request_id"] != request_id
            or receipt["prior_classification"] not in _RETIREMENTS
            or receipt["disposition"] != _RETIREMENTS[receipt["prior_classification"]]
            or not isinstance(receipt["review_reference"], str)
            or not _REFERENCE.fullmatch(receipt["review_reference"])):
        raise ValueError("invalid gateway retirement receipt: " + request_id)
    protocol._timestamp(receipt["retired_at"])
    observation = _observe(root, request_id)
    if (receipt["evidence_sha256"] != observation["evidence_sha256"]
            or receipt["prior_classification"] != observation["classification"]):
        raise ValueError("retired gateway request evidence differs: " + request_id)
    return receipt


def inspect(root, request_id=None):
    """Read only. Take no lock that would create ledger files."""
    ids = request_ids(root) if request_id is None else [_identity(request_id)]
    output = []
    for rid in ids:
        row = _observe(root, rid)
        receipt = verified_retirement(root, rid)
        if receipt is not None:
            row["classification"] = ("retired_outcome_unknown" if receipt["disposition"] == "remote_outcome_unknown" else "obsolete")
            row["retirement"] = receipt
        output.append(row)
    return output


def _fsync_directory(path):
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def retire(root, request_id, *, evidence_sha256, review_reference, confirm_obsolete):
    """Publish one immutable disposition under the existing writer locks."""
    from .ledger import dispatcher_lock, request_lock, utc_now
    _identity(request_id)
    if (confirm_obsolete is not True or not isinstance(evidence_sha256, str)
            or not _DIGEST.fullmatch(evidence_sha256)
            or not isinstance(review_reference, str) or not _REFERENCE.fullmatch(review_reference)):
        raise ValueError("retirement requires exact evidence digest, review reference and explicit obsolete confirmation")
    with dispatcher_lock(root) as root:
        if request_id not in request_ids(root):
            raise ValueError("historical request does not exist")
        directory = root / "requests" / request_id
        # Do not create the very lock which would be the only evidence of a
        # non-request. An empty directory is not an observed lock-only record.
        if not (directory / "state.json").exists() and not (directory / "request.lock").is_file():
            raise ValueError("missing historical state and original request lock")
        with request_lock(root, request_id, allow_retired=True):
            observation = _observe(root, request_id)
            if evidence_sha256 != observation["evidence_sha256"]:
                raise ValueError("historical evidence changed since review")
            existing = verified_retirement(root, request_id)
            if existing:
                if existing["schema"] != 1 or existing["review_reference"] != review_reference:
                    raise ValueError("retirement already bound to another review")
                _fsync_directory(root / "retired-requests")
                return existing
            if observation["classification"] not in _RETIREMENTS:
                raise ValueError("historical request remains " + observation["classification"]
                                 + "; no retirement without resolved execution evidence")
            path = retirement_path(root, request_id)
            path.parent.mkdir(mode=0o700, exist_ok=True)
            _fsync_directory(root)
            receipt = {"schema": 1, "request_id": request_id,
                       "evidence_sha256": evidence_sha256, "review_reference": review_reference,
                       "retired_at": utc_now(), "disposition": _RETIREMENTS[observation["classification"]],
                       "prior_classification": observation["classification"]}
            save(path, receipt)
            return receipt
