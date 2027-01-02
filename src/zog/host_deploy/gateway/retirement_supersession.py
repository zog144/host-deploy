"""Narrow append-only repair for a previously retired PR80 Fonts request.

The predecessor marker anchors the full prior manifest, not invented old
observation bytes. Only replacement of the observation by the exact PR64
missing-invocation envelope is supported. Never change or replay execution.
"""
from hashlib import sha256
import json
import os
from pathlib import Path
import stat

from . import historical as h, historical_project as project, missing_receipt as m, protocol

_OBSERVATION = "dispatch-observation.json"
_MAX_MANIFEST = 64 * 1024
_FIELDS = {
    "schema", "request_id", "command_id", "binding_sha256", "evidence_sha256",
    "predecessor_marker_sha256", "predecessor_evidence_sha256", "predecessor_manifest",
    "review_reference", "reason", "operator_uid", "retired_at", "disposition",
    "prior_classification", "observation_json", "observation_sha256",
}


def _require(condition, reason):
    if not condition:
        raise ValueError(reason)


def read_manifest(path):
    with Path(path).open("rb") as stream:
        raw = stream.read(_MAX_MANIFEST + 1)
    _require(0 < len(raw) <= _MAX_MANIFEST, "missing or oversized predecessor manifest")
    return json.loads(raw, object_pairs_hook=protocol._pairs)


def _marker(root, rid):
    path = h.retirement_path(root, rid)
    info = path.lstat()
    _require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and info.st_size <= 8192,
             "unsafe predecessor retirement marker")
    raw = path.read_bytes()
    marker = json.loads(raw, object_pairs_hook=protocol._pairs)
    _require(type(marker) is dict and set(marker) == {
        "schema", "request_id", "evidence_sha256", "review_reference", "retired_at",
        "disposition", "prior_classification",
    } and type(marker["schema"]) is int and marker["schema"] == 1
        and marker["request_id"] == rid and marker["prior_classification"] == "completed"
        and marker["disposition"] == "obsolete" and m._hash(marker["evidence_sha256"])
        and m._reference(marker["review_reference"]),
        "requires original completed schema-1 retirement marker")
    protocol._timestamp(marker["retired_at"])
    return marker, sha256(raw).hexdigest()


def _predecessor(receipt, marker, marker_sha, current):
    manifest = receipt["predecessor_manifest"]
    _require(type(manifest) is list and len(manifest) == len(current)
             and len(protocol.canonical_bytes(manifest)) <= _MAX_MANIFEST
             and project._digest(manifest) == marker["evidence_sha256"]
             == receipt["predecessor_evidence_sha256"]
             and marker_sha == receipt["predecessor_marker_sha256"],
             "predecessor marker or manifest digest differs")
    # Exact ordered comparison, including external release and send evidence.
    # The only eligible change is one existing regular observation file.
    differences = [(old, new) for old, new in zip(manifest, current) if old != new]
    if not differences:
        return False
    _require(len(differences) == 1, "unrelated historical evidence changed")
    old, new = differences[0]
    _require(type(old) is dict and set(old) == set(new) == {"path", "kind", "size", "sha256"}
             and old["path"] == new["path"] == _OBSERVATION
             and old["kind"] == new["kind"] == "file"
             and type(old["size"]) is int and 0 < old["size"] <= 8 * 1024 * 1024
             and m._hash(old["sha256"]) and old["sha256"] != new["sha256"],
             "only replacement of the previous dispatch observation is supported")
    return True


def _validate(root, rid, receipt):
    _require(type(receipt) is dict and set(receipt) == _FIELDS
             and type(receipt["schema"]) is int and receipt["schema"] == 3
             and receipt["request_id"] == rid and receipt["disposition"] == m.DISPOSITION
             and receipt["prior_classification"] == "completed"
             and all(m._hash(receipt[key]) for key in (
                 "binding_sha256", "evidence_sha256", "predecessor_marker_sha256",
                 "predecessor_evidence_sha256"))
             and m._command(receipt["command_id"]) and m._reference(receipt["review_reference"])
             and m._reason(receipt["reason"]) and type(receipt["operator_uid"]) is int
             and receipt["operator_uid"] >= 0, "invalid retirement supersession")
    marker, marker_sha = _marker(root, rid)
    directory, current, digest = h._snapshot(root, rid)
    _require(digest == receipt["evidence_sha256"], "retired gateway request evidence differs")
    changed = _predecessor(receipt, marker, marker_sha, current)
    release_name = project.manifest_name(rid)
    _require(any(item["path"] == release_name for item in current),
             "requires previously retired Project release proof")
    base = [item for item in current if item["path"] != release_name]
    predecessor_base = [item for item in receipt["predecessor_manifest"]
                        if item["path"] != release_name]
    state = project._state(directory, rid)
    dispatch, original, names = project._original_claim(directory, state, base)
    _require(receipt["command_id"] == dispatch["command_id"]
             and receipt["binding_sha256"] == dispatch["binding_sha256"],
             "original dispatch identity differs")
    value = m._observation(receipt["observation_json"], receipt["observation_sha256"])
    _require(value["request_id"] == rid and value["command_id"] == dispatch["command_id"]
             and value["target"] == dispatch["binding"]["target"]
             and value["pipeline"] is not None
             and value["pipeline"]["pipeline_id"] == original["pipeline_id"],
             "operator evidence request, CommandId, target or pipeline differs")
    old_retired = protocol._timestamp(marker["retired_at"])
    retired = protocol._timestamp(receipt["retired_at"])
    _require(protocol._timestamp(dispatch["submitted_at"]) <= old_retired <= retired,
             "retirement chronology differs")
    if not changed:
        # No repair is authorized or necessary if normal verification succeeds.
        _require(h._observe(root, rid)["classification"] == "completed"
                 and marker["evidence_sha256"] == digest
                 and h._snapshot(root, rid)[2] == digest
                 and _marker(root, rid)[1] == marker_sha,
                 "unchanged predecessor marker does not verify")
        return marker

    saved = h._json(directory / _OBSERVATION)
    _require(type(saved) is dict and set(saved) == {
        "schema", "request_id", "command_id", "observed_at", "observation",
    } and type(saved["schema"]) is int and saved["schema"] == 1
        and saved["request_id"] == rid and saved["command_id"] == dispatch["command_id"]
        and saved["observation"] == {"status": "InvocationDoesNotExist"},
        "requires exact retained missing-invocation observation")
    captured = protocol._timestamp(saved["observed_at"])
    _require(old_retired < captured <= protocol._timestamp(value["observed_at"]) <= retired,
             "unavailable invocation observation is not later than the predecessor retirement")

    # The original body is gone. The prior marker and verified preimage bind
    # the unchanged PR80 receipt, including both original provider readbacks.
    # Validate those retained reports and inspection triplet without fabricating
    # the prior envelope or claiming its now-unavailable observation time.
    release = h._json(project.path(root, rid))
    previous = release["previous"]
    report = project._read_report(previous["StandardOutputContent"])
    prior = {"inspection_command_id": previous["CommandId"],
             "producer": {"evidence_sha256": report["evidence"]["evidence_sha256"]}}
    h._check_project_inspections(directory, names, dispatch,
        {"pipeline_id": original["pipeline_id"], "inspection_command_id": prior["inspection_command_id"]},
        None)
    project._verify_bound_receipt(release, dispatch, original, prior, project._digest(predecessor_base))
    _require(protocol._timestamp(release["recorded_at"]) <= old_retired,
             "Project release proof postdates predecessor retirement")
    _require(h._snapshot(root, rid)[2] == digest and _marker(root, rid)[1] == marker_sha,
             "historical evidence changed during supersession review")
    return receipt


def _checked(root, rid, receipt):
    try:
        return _validate(root, rid, receipt)
    except (KeyError, TypeError, AttributeError, RuntimeError, OverflowError) as error:
        raise ValueError("invalid or incomplete retirement supersession evidence") from error


def verify(root, rid):
    """Verify an existing supersession on every exclusion; fail closed."""
    path = h.supersession_path(root, rid)
    info = path.lstat()
    _require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1,
             "unsafe retirement supersession")
    receipt = h._json(path)
    result = _checked(root, rid, receipt)
    _require(result == receipt, "supersession requires changed predecessor evidence")
    return result


def supersede(root, rid, *, command_id, evidence_sha256, predecessor_marker_sha256,
              predecessor_evidence_sha256, predecessor_manifest, observation_json,
              observation_sha256, review_reference, reason, confirm_unknown, dry_run=False):
    """Read-only preview, or serialized single publication of an exact decision."""
    from .ledger import dispatcher_lock, request_lock, utc_now

    root = Path(root)
    h._identity(rid)
    _require(confirm_unknown is True and m._command(command_id)
             and all(m._hash(value) for value in (
                 evidence_sha256, predecessor_marker_sha256, predecessor_evidence_sha256))
             and m._reference(review_reference) and m._reason(reason),
             "requires exact identities, digests, reason, review and unknown-outcome confirmation")
    m._observation(observation_json, observation_sha256)

    def operation(root):
        _require(rid in h.request_ids(root) and h.retirement_path(root, rid).is_file(),
                 "requires retained request and predecessor retirement")
        directory, _, _ = h._snapshot(root, rid)
        state = project._state(directory, rid)
        from .ledger import _validate_dispatch_record
        dispatch = _validate_dispatch_record(h._json(directory / "dispatch.json"), state)
        identity = {
            "schema": 3, "request_id": rid, "command_id": command_id,
            "binding_sha256": dispatch["binding_sha256"], "evidence_sha256": evidence_sha256,
            "predecessor_marker_sha256": predecessor_marker_sha256,
            "predecessor_evidence_sha256": predecessor_evidence_sha256,
            "predecessor_manifest": predecessor_manifest, "observation_json": observation_json,
            "observation_sha256": observation_sha256, "review_reference": review_reference,
            "reason": reason, "operator_uid": os.geteuid(), "disposition": m.DISPOSITION,
            "prior_classification": "completed",
        }
        path = h.supersession_path(root, rid)
        if path.exists() or path.is_symlink():
            existing = verify(root, rid)
            _require(all(existing.get(key) == val for key, val in identity.items()),
                     "supersession already bound to another decision")
            if not dry_run:
                h._fsync_directory(path.parent)
            return existing
        receipt = dict(identity, retired_at=utc_now())
        result = _checked(root, rid, receipt)
        if result != receipt or dry_run:
            return result
        path.parent.mkdir(mode=0o700, exist_ok=True)
        h._fsync_directory(root)
        h.save(path, receipt)
        return receipt

    if dry_run:
        # Caller must retain the external writer fence. Never create a lock
        # or directory in a read-only preview.
        return operation(root)
    with dispatcher_lock(root) as root:
        _require(rid in h.request_ids(root) and h.retirement_path(root, rid).is_file(),
                 "requires retained request and predecessor retirement")
        with request_lock(root, rid, allow_retired=True):
            return operation(root)
