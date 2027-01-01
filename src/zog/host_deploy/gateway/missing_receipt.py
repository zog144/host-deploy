"""Explicit local retirement of one submitted SSM dispatch, outcome unknown.

An operator assertion is not an authenticated SSM result or Project release
receipt. Keep it in a distinct retirement tombstone, never in execution state.
"""
import hashlib
import json
import os
from pathlib import Path
import re
import uuid

from . import historical as h, protocol

SCHEMA = "host-deploy-ssm-receipt-unavailable-evidence-v1"
DISPOSITION = "remote_outcome_unknown"
MAX_EVIDENCE_BYTES = 16 * 1024
_FIELDS = {
    "schema", "request_id", "evidence_sha256", "review_reference", "retired_at",
    "disposition", "prior_classification", "command_id", "binding_sha256",
    "operator_uid", "reason", "observation_json", "observation_sha256",
}


def _require(condition, reason):
    if not condition:
        raise ValueError(reason)


def _command(value):
    try:
        return isinstance(value, str) and str(uuid.UUID(value)) == value
    except ValueError:
        return False


def _reference(value):
    return isinstance(value, str) and h._REFERENCE.fullmatch(value) is not None


def _reason(value):
    return (isinstance(value, str) and 1 <= len(value) <= 512
            and bool(value.strip()) and all(32 <= ord(ch) < 127 for ch in value))


def _hash(value):
    return isinstance(value, str) and h._DIGEST.fullmatch(value) is not None


def _observation(text, digest):
    _require(isinstance(text, str) and _hash(digest),
             "exact operator observation SHA-256 required")
    raw = text.encode("utf-8")
    _require(0 < len(raw) <= MAX_EVIDENCE_BYTES and hashlib.sha256(raw).hexdigest() == digest,
             "operator observation bytes differ or exceed limit")
    try:
        value = json.loads(text, object_pairs_hook=protocol._pairs)
    except (ValueError, TypeError):
        raise ValueError("invalid operator observation JSON") from None
    _require(type(value) is dict and set(value) == {
        "schema", "request_id", "command_id", "target", "observed_at",
        "ssm_status", "ssm_reference", "target_state", "target_reference", "pipeline",
    } and value["schema"] == SCHEMA
        and value["ssm_status"] == "InvocationDoesNotExist"
        and value["target_state"] in ("stopped", "terminated")
        and _reference(value["ssm_reference"]) and _reference(value["target_reference"]),
        "requires reviewed missing invocation and stopped or terminated target evidence")
    protocol._timestamp(value["observed_at"])
    pipeline = value["pipeline"]
    if pipeline is not None:
        _require(type(pipeline) is dict and set(pipeline) == {
            "pipeline_id", "status", "released", "reference",
        } and isinstance(pipeline["pipeline_id"], str)
            and h._ID.fullmatch(pipeline["pipeline_id"])
            and pipeline["status"] == "released" and pipeline["released"] is True
            and _reference(pipeline["reference"]),
            "operator pipeline evidence must identify an observed released pipeline")
    return value


def read_observation(path):
    # Bound size before reading. Preserve the exact UTF-8 bytes in the receipt.
    with Path(path).open("rb") as stream:
        raw = stream.read(MAX_EVIDENCE_BYTES + 1)
    _require(0 < len(raw) <= MAX_EVIDENCE_BYTES, "missing or oversized operator observation")
    try:
        return raw.decode("utf-8")
    except UnicodeError:
        raise ValueError("operator observation must be UTF-8") from None


def _candidate(root, rid, observation):
    from .ledger import _validate_dispatch_record
    from .historical_project import _original, _state
    from .image_build_execution import _binding
    root = Path(root)
    directory, files, digest = h._snapshot(root, rid)
    _require(digest == observation["evidence_sha256"] and observation["classification"] == "active",
             "requires unchanged recognized active dispatch evidence")
    state = _state(directory, rid)
    stages = state["states"]
    _require(stages["acceptance"] == "accepted" and stages["admission"] == "admitted"
             and stages["dispatch"] == "submitted" and stages["completion"] == "running",
             "requires accepted admitted submitted running dispatch")
    dispatch = _validate_dispatch_record(h._json(directory / "dispatch.json"), state)
    _require(dispatch["phase"] == "submitted" and _command(dispatch["command_id"]),
             "requires recorded SSM CommandId")
    for name in ("prepared_at", "attempt_started_at", "submitted_at"):
        protocol._timestamp(dispatch[name])
    names = {item["path"] for item in files}
    local = {name for name in names if not name.startswith("gateway/")}
    _require("remote-result.json" not in local and "generic-pipeline.json" not in local,
             "retained result or generic stage requires its own reconciliation")
    binding = dispatch["binding"]
    pipeline = None
    prior_time = dispatch["submitted_at"]
    # The observed historical Fonts case has a prior pending claim and one
    # protected inspection. Reuse its exact accepted validator; never fetch the
    # old SSM inspection or claim that the later operator attestation is it.
    if binding.get("schema") == 4:
        dispatch, original, _, prior_time = _original(directory, state, files)
        pipeline = original["pipeline_id"]
    else:
        _binding(dispatch)
        from .image_build_dispatch import _remote_request
        request = state["request"]
        params = request["parameters"]
        _require(request["operation"] in {"build.status", "build.resume", "build.cancel"}
                 and binding["lane"] == params["lane"],
                 "unsupported direct dispatch operation")
        expected, extra = _remote_request(request, {
            "source_repository": binding["source"]["repository"],
            "source_revision": binding["source"]["revision"],
        })
        _require(extra is None and binding["remote_request"] == expected
                 and local <= h._BASIC | {"dispatch.json", "runtime-preflight.json",
                                           "dispatch-observation.json"}
                 and h._matches_external_intents(root, names - local, state, dispatch, []),
                 "unsupported or conflicting direct dispatch evidence")
        pipeline = params["pipeline_id"]
        if "dispatch-observation.json" in local:
            saved = h._json(directory / "dispatch-observation.json")
            _require(type(saved) is dict and set(saved) == {
                "schema", "request_id", "command_id", "observed_at", "observation",
            } and type(saved["schema"]) is int and saved["schema"] == 1
                and saved["request_id"] == rid and saved["command_id"] == dispatch["command_id"]
                and h._ssm_status(saved["observation"], dispatch["command_id"]) in h._SSM_PENDING,
                "retained SSM observation is not bound nonterminal evidence")
            prior_time = saved["observed_at"]
    target = binding["target"]
    _require(type(target) is dict and set(target) == {"account_id", "region", "instance_id"}
             and isinstance(target["account_id"], str) and re.fullmatch(r"[0-9]{12}", target["account_id"])
             and isinstance(target["region"], str) and re.fullmatch(r"[a-z0-9-]{1,64}", target["region"])
             and isinstance(target["instance_id"], str) and re.fullmatch(r"i-[0-9a-f]{8,32}", target["instance_id"]),
             "invalid bound SSM target")
    earliest = max(protocol._timestamp(prior_time), protocol._timestamp(dispatch["submitted_at"]))
    _require(h._snapshot(root, rid)[2] == digest, "request evidence changed during review")
    return dispatch, pipeline, earliest


def _validate(root, rid, receipt, observation):
    _require(type(receipt) is dict and set(receipt) == _FIELDS
             and type(receipt["schema"]) is int and receipt["schema"] == 2
             and receipt["request_id"] == rid and receipt["disposition"] == DISPOSITION
             and receipt["prior_classification"] == "active"
             and _hash(receipt["evidence_sha256"]) and _hash(receipt["binding_sha256"])
             and _reference(receipt["review_reference"]) and _reason(receipt["reason"])
             and type(receipt["operator_uid"]) is int and receipt["operator_uid"] >= 0
             and _command(receipt["command_id"]),
             "invalid missing-receipt retirement")
    _require(receipt["evidence_sha256"] == observation["evidence_sha256"],
             "retired gateway request evidence differs")
    dispatch, pipeline, earliest = _candidate(root, rid, observation)
    value = _observation(receipt["observation_json"], receipt["observation_sha256"])
    observed = protocol._timestamp(value["observed_at"])
    retired = protocol._timestamp(receipt["retired_at"])
    _require(receipt["command_id"] == dispatch["command_id"] == value["command_id"]
             and receipt["binding_sha256"] == dispatch["binding_sha256"]
             and value["request_id"] == rid and value["target"] == dispatch["binding"]["target"],
             "operator evidence request, CommandId or target differs")
    _require(earliest <= observed <= retired, "operator observation time differs from dispatch history")
    _require((value["pipeline"] is None if pipeline is None
              else value["pipeline"] is not None and value["pipeline"]["pipeline_id"] == pipeline),
             "operator evidence pipeline identity differs")
    return receipt


def verify(root, rid, receipt, observation):
    """Recheck every exclusion against unchanged retained bytes."""
    try:
        return _validate(root, rid, receipt, observation)
    except (KeyError, TypeError, AttributeError, RuntimeError, OverflowError) as error:
        raise ValueError("invalid or changed missing-receipt retirement evidence") from error


def retire(root, rid, *, command_id, evidence_sha256, observation_json,
           observation_sha256, review_reference, reason, confirm_unknown):
    from .ledger import dispatcher_lock, request_lock, utc_now
    h._identity(rid)
    _require(confirm_unknown is True and _command(command_id) and _hash(evidence_sha256)
             and _reference(review_reference) and _reason(reason),
             "requires exact identities, digest, reason, review and explicit unknown-outcome confirmation")
    _observation(observation_json, observation_sha256)
    with dispatcher_lock(root) as root:
        _require(rid in h.request_ids(root), "historical request does not exist")
        _require((root / "requests" / rid / "state.json").is_file(), "missing historical state")
        with request_lock(root, rid, allow_retired=True):
            observation = h._observe(root, rid)
            _require(evidence_sha256 == observation["evidence_sha256"], "historical evidence changed since review")
            existing = h.verified_retirement(root, rid)
            identity = {"schema": 2, "request_id": rid, "disposition": DISPOSITION,
                        "prior_classification": "active", "command_id": command_id,
                        "evidence_sha256": evidence_sha256, "review_reference": review_reference,
                        "reason": reason, "operator_uid": os.geteuid(),
                        "observation_json": observation_json, "observation_sha256": observation_sha256}
            if existing is not None:
                _require(all(existing.get(key) == value for key, value in identity.items()),
                         "retirement already bound to another decision")
                h._fsync_directory(root / "retired-requests")
                return existing
            dispatch, _, _ = _candidate(root, rid, observation)
            receipt = dict(identity, binding_sha256=dispatch["binding_sha256"], retired_at=utc_now())
            verify(root, rid, receipt, observation)
            path = h.retirement_path(root, rid)
            path.parent.mkdir(mode=0o700, exist_ok=True)
            h._fsync_directory(root)
            h.save(path, receipt)
            return receipt
