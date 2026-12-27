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
_BASIC = {"state.json", "transport.json", "admission.json"}
_EXECUTION = {"dispatch.json", "runtime-preflight.json", "dispatch-observation.json",
              "remote-result.json", "generic-pipeline.json"}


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


def has_retirement(root, request_id):
    path = retirement_path(root, request_id)
    return path.exists() or path.is_symlink()


def request_ids(root):
    requests = _directory(root, "requests")
    ids = []
    if requests.exists():
        for path in sorted(requests.iterdir()):
            if not _ID.fullmatch(path.name):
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
    return ids


def _snapshot(root, request_id):
    directory = _directory(root, "requests") / _identity(request_id)
    if directory.is_symlink() or not directory.is_dir():
        raise ValueError("missing or unsafe historical request directory")
    files = []
    def walk(base):
        for path in sorted(base.iterdir()):
            name = path.relative_to(directory).as_posix()
            info = path.lstat()
            if stat.S_ISDIR(info.st_mode):
                files.append({"path": name, "kind": "directory"})
                walk(path)
                continue
            if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
                raise ValueError("unsafe historical request evidence entry")
            # The empty advisory lock is not request or execution evidence.
            if name == "request.lock" and info.st_size == 0:
                continue
            digest = hashlib.sha256()
            with path.open("rb") as stream:
                for chunk in iter(lambda: stream.read(1024 * 1024), b""):
                    digest.update(chunk)
            files.append({"path": name, "kind": "file", "size": info.st_size,
                          "sha256": digest.hexdigest()})
    walk(directory)
    return directory, files, hashlib.sha256(protocol.canonical_bytes(files)).hexdigest()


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


def _classify(directory, state, files):
    # A failed generic supervisor does not necessarily mean a remote build
    # is terminal (e.g. inspection budget exhausted). Do not infer it.
    from .ledger import _validate_dispatch_record, _detached_json
    names = {entry["path"] for entry in files}
    stages = state["states"]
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
            if (dispatch["phase"] == "prepared" and stages["dispatch"] == "prepared"
                    and generic["phase"] in {"completed", "failed"} and steps
                    and all(step["phase"] == "completed" and step["command_id"] for step in steps)
                    and steps[-1]["name"] in {"submit", "inspect"}
                    and steps[-1]["result"]["result"]["status"] in {"completed", "failed", "released"}
                    and names <= _BASIC | _EXECUTION):
                return "completed", "terminal generic producer receipt retained; external confirmation required"
            if generic["phase"] == "uncertain" or generic["phase"] in {"failed", "completed"}:
                return "uncertain", "generic journal does not establish a terminal producer outcome"
            return "active", "generic operation has not completed"
        if (dispatch["phase"] == "submitted" and stages["dispatch"] == "submitted"
                and stages["completion"] in _TERMINAL and names <= _BASIC | _EXECUTION):
            if "remote-result.json" in names:
                result = _json(directory / "remote-result.json")
                _, digest = _detached_json(result["result"], "remote result receipt")
                if (result["schema"] != 1 or result["request_id"] != state["request_id"]
                        or result["command_id"] != dispatch["command_id"]
                        or result["completion"] != stages["completion"]
                        or result["result_sha256"] != digest):
                    return "uncertain", "terminal result does not match dispatch"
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
    try:
        raw = _json(directory / "state.json")
        if isinstance(raw, dict):
            result["request_shape"] = _shape(raw.get("request"))
        try:
            state = protocol.validate_state(raw)
            result["schema"] = "current-v1"
        except (ValueError, TypeError, KeyError, AttributeError):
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
    except (OSError, ValueError, TypeError, KeyError, AttributeError):
        pass
    if _snapshot(root, request_id)[2] != digest:
        raise ValueError("request evidence changed during inspection; retry under writer fence")
    return result


def verified_retirement(root, request_id):
    path = retirement_path(root, request_id)
    if not has_retirement(root, request_id):
        return None
    receipt = _json(path)
    if (not isinstance(receipt, dict) or set(receipt) != {
        "schema", "request_id", "evidence_sha256", "review_reference", "retired_at",
        "disposition", "prior_classification"
    } or type(receipt["schema"]) is not int or receipt["schema"] != 1
            or receipt["request_id"] != request_id or receipt["disposition"] != "obsolete"
            or receipt["prior_classification"] not in {"obsolete_candidate", "completed"}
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
            row["classification"] = "obsolete"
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
        with request_lock(root, request_id, allow_retired=True):
            observation = _observe(root, request_id)
            if evidence_sha256 != observation["evidence_sha256"]:
                raise ValueError("historical evidence changed since review")
            existing = verified_retirement(root, request_id)
            if existing:
                if existing["review_reference"] != review_reference:
                    raise ValueError("retirement already bound to another review")
                _fsync_directory(root / "retired-requests")
                return existing
            if observation["classification"] not in {"obsolete_candidate", "completed"}:
                raise ValueError("historical request remains " + observation["classification"]
                                 + "; no retirement without resolved execution evidence")
            path = retirement_path(root, request_id)
            path.parent.mkdir(mode=0o700, exist_ok=True)
            _fsync_directory(root)
            receipt = {"schema": 1, "request_id": request_id,
                       "evidence_sha256": evidence_sha256, "review_reference": review_reference,
                       "retired_at": utc_now(), "disposition": "obsolete",
                       "prior_classification": observation["classification"]}
            save(path, receipt)
            return receipt
