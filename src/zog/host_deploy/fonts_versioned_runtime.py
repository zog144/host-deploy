"""Read-only versioned controller deployment and inherited-child admission.

Source acceptance never selects a service or permits first Fonts compilation.
The root-owned installer retains the existing unit and the whole old runtime
separately before selecting a new immutable generation. The live Host's
root-control owner must independently authenticate its peer-to-child binding.
"""
from __future__ import annotations

import base64
import csv
import hashlib
import io
import json
import os
from pathlib import Path, PurePosixPath
import re
import stat
import shlex
import subprocess

from . import fonts_unit_composition as composition
from . import fonts_issuer_persistence as issuer_persistence
from . import compiler_legacy_rollback as legacy_rollback

SCHEMA = "zog-first-fonts-versioned-controller-selection-v1"
CONTRACT = "zog-build-inherited-peer-v2"
RELEASES = "/opt/zog/compiler-runtime/versions"
ROLLBACK = "/opt/zog/compiler-runtime/rollback"
UNIT_DIR = "/etc/systemd/system"
SELECTIONS = "/var/lib/zog/compiler-runtime/selections"
ROOT_CONTROL_BUILD_STATE = "/var/lib/zog/build-resources"
COMPONENTS = frozenset({"root-control", "box-control", "image-build"})
# Actual clean Git checkout SHA256 inventories measured by the exact-revision
# CI #46197809556 on 2026-11-28. These are source bytes, NOT installed module/RECORD hashes.
# Each new candidate requires an explicit reviewed source change to these pins.
SELECTED_SOURCES = {
    "root-control": {
        "revision": "4d1e3c0e18f9474f328d13fadb0688d8a63898a4",
        "source_tree_sha256": "8c999bb95c95386fe1285524b62aa3212b90b85efae4c71006b5edcf635c847d",
    },
    "box-control": {
        "revision": "b5903779e72ea852a125a268dcd35189339dc4ae",
        "source_tree_sha256": "46e0b09fe35a0aff54e5bcf49e4f855b6091705e14723b39df63137b392b5380",
    },
    "image-build": {
        "revision": "3451012aa81f0630b2326035613f2e55df0a2c7d",
        "source_tree_sha256": "34fbf6cd6b83a3139ea15b4bb65bbfb10d5ed1e0180a55ab2cd7d80f5be27f4e",
    },
}
MODULE_PATH_SUFFIXES = {
    "root-control-module": "/zog/root_control/build.py",
    "box-control-module": "/zog/box_control/build_jobs.py",
    "image-build-module": "/zog/image_build/box_control_adapter.py",
}
REQUIRED_FILES = frozenset(MODULE_PATH_SUFFIXES)
SEPARATE_RECORD_ROLES = frozenset({
    "root-control-record", "box-control-record", "image-build-record",
})
AGGREGATE_RECORD_ROLES = frozenset({"zog-record"})
_HEX = re.compile(r"[0-9a-f]{64}\Z")
_GIT = re.compile(r"[0-9a-f]{40}\Z")
_ID = re.compile(r"[0-9a-f]{32,64}\Z")
_UNIT = re.compile(r"zog-[a-z0-9-]+\.service\Z")


class RuntimeHold(RuntimeError):
    """The selected service/build has not satisfied the native admission gate."""


def _exact(value, keys, title):
    if type(value) is not dict or set(value) != set(keys):
        raise RuntimeHold("invalid " + title)
    return value


def _digest(value):
    return hashlib.sha256(json.dumps(
        value, sort_keys=True, ensure_ascii=True,
        separators=(",", ":"), allow_nan=False,
    ).encode("ascii")).hexdigest()


def _hash(value, title):
    if type(value) is not str or _HEX.fullmatch(value) is None:
        raise RuntimeHold("invalid " + title)
    return value


def _path(value, title):
    if (type(value) is not str or not value.startswith("/")
            or "\0" in value or len(value) > 1024
            or any(p in {"", ".", ".."} for p in value.split("/")[1:])
            or str(PurePosixPath(value)) != value):
        raise RuntimeHold("invalid " + title)
    return value


def _under(path, directory):
    return path.startswith(directory + "/")


def _profile_pins(profile):
    if profile is None:
        return {"schema": SCHEMA, "sources": SELECTED_SOURCES, "lane": "gateway-first-fonts-runtime"}
    from .compiler_release_profiles import pins
    return pins(profile)


def _module_suffixes(profile):
    # Keep the historical Boot A / R5 three-module contract unchanged.
    return (dict(MODULE_PATH_SUFFIXES, **{"build-record-module": "/zog/build_record/__init__.py"})
            if profile == "fonts" else MODULE_PATH_SUFFIXES)


def _record_roles(profile):
    return frozenset(role.removesuffix("-module") + "-record"
                     for role in _module_suffixes(profile))


def _predecessor_path(selection):
    """Fixed-profile path policy; receipt and live bytes are checked separately."""
    old = _path(selection["rollback"]["original_runtime"], "original runtime")
    candidate = Path(RELEASES) / selection["release_id"]
    prior = Path(old)
    if prior == candidate:
        raise RuntimeHold("predecessor is the candidate itself")
    if old != issuer_persistence.RETIRED_COMPILER_RUNTIME and not (
            prior.parent == Path(RELEASES) and _ID.fullmatch(prior.name)):
        raise RuntimeHold("predecessor is not a reviewed legacy compiler or immediate version sibling")
    if prior == Path(RELEASES) or prior in candidate.parents or candidate in prior.parents:
        raise RuntimeHold("predecessor aliases candidate tree")
    starts = selection["composition"]["original_effective"]["ExecStart"]
    if len(starts) != 1:
        raise RuntimeHold("original effective ExecStart is ambiguous")
    start = starts[0]
    exe = _path(start["path"], "original effective executable")
    try:
        argv = shlex.split(start["argv"])
    except ValueError as error:
        raise RuntimeHold("original effective ExecStart argv is ambiguous") from error
    if not argv or argv[0] != exe or not _under(exe, old):
        raise RuntimeHold("original effective ExecStart does not belong to predecessor")
    # A selected service must not retain the predecessor in its effective
    # configuration. The old fragment alone may have an obsolete command.
    for value in selection["composition"]["selected_effective"].values():
        if old in str(value):
            raise RuntimeHold("predecessor remains in selected effective unit")
    return old


def validate(selection, *, _profile=None):
    """Validate reviewed source pins and immutable install/rollback selection."""
    selected = _profile_pins(_profile)
    fields = {"schema", "contract", "release_id", "sources",
              "service", "rollback", "composition", "files", "installed_tree_sha256", "lane"}
    if _profile is not None:
        fields.add("wheelhouse_manifest_sha256")
    _exact(selection, fields, "selection")
    if _profile is not None and selection["wheelhouse_manifest_sha256"] != selected["manifest_sha256"]:
        raise RuntimeHold("wheelhouse manifest differs from selected package")
    if selection["schema"] != selected["schema"] or selection["contract"] != CONTRACT:
        raise RuntimeHold("unsupported versioned inherited-identity contract")
    release = selection["release_id"]
    if type(release) is not str or _ID.fullmatch(release) is None:
        raise RuntimeHold("invalid immutable release identifier")
    folder = RELEASES + "/" + release
    sources = _exact(selection["sources"], selected["sources"], "source selection")
    for role, source in sources.items():
        _exact(source, {"revision", "source_tree_sha256"}, role + " source")
        if type(source["revision"]) is not str or _GIT.fullmatch(source["revision"]) is None:
            raise RuntimeHold("invalid " + role + " immutable Git commit")
        _hash(source["source_tree_sha256"], role + " source tree")
        if source != selected["sources"][role]:
            raise RuntimeHold("selected " + role + " source revision or tree SHA256 differs from pinned tuple")
    service = _exact(selection["service"], {"name", "staged_unit", "active_unit",
                                            "staged_sha256", "exec_start"},
                     "service selection")
    if type(service["name"]) is not str or _UNIT.fullmatch(service["name"]) is None:
        raise RuntimeHold("invalid controller service unit")
    if _path(service["staged_unit"], "staged unit") != (
            folder + "/systemd/" + service["name"]):
        raise RuntimeHold("staged unit is not owned by selected version")
    if _path(service["active_unit"], "active unit") != (
            UNIT_DIR + "/" + service["name"]):
        raise RuntimeHold("active service selection differs")
    _hash(service["staged_sha256"], "selected unit bytes")
    exe = _path(service["exec_start"], "selected executable")
    if not _under(exe, folder + "/bin"):
        raise RuntimeHold("service executable is not version-owned")
    try:
        comp = composition.validate(selection["composition"])
        if (comp["original_fragment"]["path"] != service["active_unit"]
                or comp["original_fragment"]["sha256"] !=
                   selection["rollback"]["unit_sha256"]):
            raise composition.CompositionHold("original fragment review binding differs")
        if (comp["selected_fragment"]["path"] != service["staged_unit"]
                or comp["selected_fragment"]["sha256"] !=
                   service["staged_sha256"]):
            raise composition.CompositionHold("selected fragment review binding differs")
        selected_start = comp["selected_effective"]["ExecStart"]
        if len(selected_start) != 1 or selected_start[0]["path"] != exe:
            raise composition.CompositionHold(
                "reviewed stable ExecStart executable is not the versioned executable")
        # Prior compiler /opt runtime may be preserved for rollback, but may
        # not silently remain in the new unit's selected command/restrictions.
        for property_value in comp["selected_effective"].values():
            if "/opt/zog/fonts-controller-d9dfd6c0-20261114" in str(property_value):
                raise composition.CompositionHold(
                    "old compiler runtime remains in selected effective unit")
    except (composition.CompositionHold,
            issuer_persistence.IssuerPersistenceHold) as error:
        raise RuntimeHold(str(error)) from error
    rollback_fields = {"saved_unit", "unit_sha256", "saved_runtime_root",
                       "runtime_tree_sha256", "original_runtime",
                       "legacy_inventory_schema", "legacy_inventory_sha256",
                       "python_interpreter_chain"}
    if _profile is not None:
        rollback_fields.add("preservation_sha256")
    rollback = _exact(selection["rollback"], rollback_fields, "rollback selection")
    if _profile is not None:
        _hash(rollback["preservation_sha256"], "externally reviewed preservation receipt SHA256")
        _predecessor_path(selection)
    if (_path(rollback["saved_unit"], "rollback unit") !=
            ROLLBACK + "/" + release + "/" + service["name"]):
        raise RuntimeHold("rollback unit location differs")
    _hash(rollback["unit_sha256"], "rollback service bytes")
    saved_root = _path(rollback["saved_runtime_root"], "rollback runtime")
    if not _under(saved_root, ROLLBACK + "/" + release):
        raise RuntimeHold("old runtime must be retained in separate rollback custody")
    if _profile is not None and saved_root != ROLLBACK + "/" + release + "/previous-runtime":
        raise RuntimeHold("preserved predecessor copy location differs")
    _hash(rollback["runtime_tree_sha256"], "rollback runtime inventory")
    if rollback["legacy_inventory_schema"] != legacy_rollback.SCHEMA:
        raise RuntimeHold("unknown legacy rollback inventory format")
    _hash(rollback["legacy_inventory_sha256"], "legacy rollback inventory")
    original_runtime = _path(rollback["original_runtime"], "original runtime")
    if original_runtime == saved_root or original_runtime.startswith(ROLLBACK + "/"):
        raise RuntimeHold("original runtime path aliases rollback custody")
    try:
        legacy_rollback.validate_chain(rollback["python_interpreter_chain"])
    except legacy_rollback.LegacyHold as error:
        raise RuntimeHold(str(error)) from error
    if saved_root == folder or saved_root.startswith(folder + "/"):
        raise RuntimeHold("rollback runtime aliases selected version")
    lane = _exact(selection["lane"],
                  {"name", "specification_sha256", "enabled"}, "Fonts lane")
    if lane["name"] != selected["lane"] or lane["enabled"] is not False:
        raise RuntimeHold("Fonts lane must remain explicitly disabled")
    _hash(lane["specification_sha256"], "lane candidate specification")
    _hash(selection["installed_tree_sha256"], "selected version complete installed tree")
    modules = _module_suffixes(_profile)
    separate_records = _record_roles(_profile)
    files = selection["files"]
    if type(files) is not list or len(files) < len(modules) + 1 or len(files) > 4096:
        raise RuntimeHold("incomplete installed-byte inventory")
    seen_names, seen_paths = set(), set()
    for item in files:
        _exact(item, {"role", "path", "sha256", "size"}, "installed file")
        role = item["role"]
        if (type(role) is not str or not re.fullmatch(r"[a-z0-9-]{1,64}", role)
                or role in seen_names):
            raise RuntimeHold("duplicate or invalid installed file role")
        seen_names.add(role)
        path = _path(item["path"], "installed file path")
        if not _under(path, folder) or path in seen_paths:
            raise RuntimeHold("installed bytes are not independently versioned")
        seen_paths.add(path)
        if role in modules and not path.endswith(modules[role]):
            raise RuntimeHold("installed critical module path differs from selected component")
        if (role in separate_records | AGGREGATE_RECORD_ROLES
                and not path.endswith(".dist-info/RECORD")):
            raise RuntimeHold("installed RECORD role must name an actual distribution RECORD")
        if role == "build-record-record" and _profile == "fonts" and not path.endswith("/build_record-0.8.2.dist-info/RECORD"):
            raise RuntimeHold("Build Record distribution version differs")
        if _profile == "r5" and role in {"build-record-module", "build-record-record"}:
            raise RuntimeHold("R5 profile excludes Build Record")
        _hash(item["sha256"], "installed file SHA256")
        if type(item["size"]) is not int or not 0 < item["size"] <= 512 * 1024 * 1024:
            raise RuntimeHold("invalid installed file length")
    if not set(modules).issubset(seen_names):
        raise RuntimeHold("controller/producer critical module closure is incomplete")
    record_roles = seen_names & (separate_records | AGGREGATE_RECORD_ROLES)
    if record_roles not in (separate_records, AGGREGATE_RECORD_ROLES):
        raise RuntimeHold("installed distribution RECORD closure is incomplete")
    if _profile is not None:
        if record_roles != separate_records:
            raise RuntimeHold("profile requires separate component wheel RECORDs")
        for item in files:
            expected = selected["modules"].get(item["role"])
            if expected is not None and any(item[k] != v for k,v in expected.items()):
                raise RuntimeHold("critical module bytes differ from pinned wheelhouse")
    return selection


def source_tree_sha256(source):
    """Immutable SHA256 inventory of a clean, tracked, regular Git checkout."""
    source = Path(source)
    if source.is_symlink() or not source.is_dir():
        raise RuntimeHold("selected source is not a real directory")
    try:
        def git(*args):
            return subprocess.check_output(
                ["git", "-C", str(source), *args],
                stderr=subprocess.DEVNULL, timeout=30)
        commit = git("rev-parse", "--verify", "HEAD").decode("ascii").strip()
        changed = git("status", "--porcelain=v1", "--untracked-files=all")
        paths = git("ls-files", "-z").split(bytes([0]))
    except (OSError, subprocess.SubprocessError, UnicodeError) as error:
        raise RuntimeHold("cannot authenticate exact Git source checkout") from error
    if _GIT.fullmatch(commit) is None or changed:
        raise RuntimeHold("source Git revision unavailable or checkout is dirty")
    inventory = []
    for raw in paths:
        if not raw:
            continue
        try:
            rel = raw.decode("utf-8")
        except UnicodeError as error:
            raise RuntimeHold("non-UTF8 tracked source path") from error
        if (not rel or rel.startswith("/") or "\0" in rel
                or any(part in {"", ".", ".."} for part in rel.split("/"))):
            raise RuntimeHold("unsafe tracked source path")
        file = source / rel
        if any(parent.is_symlink() for parent in file.parents if parent != source.parent):
            raise RuntimeHold("linked tracked source ancestor")
        info = file.lstat()
        if not stat.S_ISREG(info.st_mode) or info.st_size > 512 * 1024 * 1024:
            raise RuntimeHold("tracked source file is linked or nonregular")
        raw_bytes = file.read_bytes()
        if len(raw_bytes) != info.st_size:
            raise RuntimeHold("tracked source changed during SHA256 review")
        inventory.append({"path": rel, "size": len(raw_bytes),
                          "sha256": hashlib.sha256(raw_bytes).hexdigest()})
    if not inventory:
        raise RuntimeHold("selected Git source is empty")
    return {"revision": commit, "source_tree_sha256": _digest(inventory)}


def inspect_sources(selection, checkouts, *, _profile=None):
    """Verify every exact clean source revision and tracked byte tree."""
    validate(selection, _profile=_profile)
    roles = _profile_pins(_profile)["sources"]
    _exact(checkouts, roles, "source checkout selection")
    if len({str(Path(path).resolve()) for path in checkouts.values()}) != len(roles):
        raise RuntimeHold("controller and producer sources must be distinct")
    for role in sorted(roles):
        if source_tree_sha256(checkouts[role]) != selection["sources"][role]:
            raise RuntimeHold("reviewed " + role + " source revision or SHA256 differs")
    return {"schema": _profile_pins(_profile)["schema"], "status": "exact-source-bytes-verified",
            "selection_sha256": selection_sha256(selection, _profile=_profile),
            "execution_authorized": False}


def selection_sha256(selection, *, _profile=None):
    return _digest(validate(selection, _profile=_profile))


def selection_bytes(selection, *, _profile=None):
    """Deterministic reviewed selection; raw file digest remains separate."""
    return (json.dumps(validate(selection, _profile=_profile), sort_keys=True, ensure_ascii=True,
                       separators=(",", ":"), allow_nan=False) + chr(10)).encode("ascii")


def load_reviewed_selection(path, expected_sha256, *, _profile=None):
    """Root-owned reviewed input; exact external selection hash is required.

    This only establishes the integrity of a locally selected manifest, not
    permission to change a unit, send a build or assert an authenticated peer.
    """
    _hash(expected_sha256, "externally approved selection SHA256")
    path = _path(path, "selection manifest")
    if not _under(path, SELECTIONS) or not path.endswith(".json"):
        raise RuntimeHold("selection must reside in protected local custody")
    for parent in reversed(Path(path).parents):
        if parent.is_symlink():
            raise RuntimeHold("linked selection manifest ancestor")
        if parent == Path(SELECTIONS):
            info = parent.stat()
            if info.st_uid != 0 or info.st_gid != 0 or info.st_mode & 0o022:
                raise RuntimeHold("reviewed selection directory is not root-protected")
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK)
        try:
            info = os.fstat(fd)
            if (not stat.S_ISREG(info.st_mode) or info.st_uid != 0
                    or info.st_gid != 0 or info.st_nlink != 1
                    or info.st_mode & 0o022 or not 0 < info.st_size <= 1024 * 1024):
                raise RuntimeHold("selected manifest has unsafe ownership or size")
            raw = os.read(fd, info.st_size + 1)
            if len(raw) != info.st_size:
                raise RuntimeHold("selected manifest changed during inspection")
        finally:
            os.close(fd)
    except OSError as error:
        raise RuntimeHold("cannot read reviewed local selection") from error
    if hashlib.sha256(raw).hexdigest() != expected_sha256:
        raise RuntimeHold("selected manifest bytes differ from externally approved digest")
    try:
        selected = validate(json.loads(raw), _profile=_profile)
        if raw != selection_bytes(selected, _profile=_profile):
            raise RuntimeHold("reviewed selection file is not canonical")
        if Path(path).name != selected["release_id"] + ".json":
            raise RuntimeHold("reviewed selection filename differs from release")
        return selected
    except (ValueError, UnicodeError, TypeError, KeyError) as error:
        raise RuntimeHold("invalid reviewed runtime selection JSON") from error


def _read_fixed(path, expected_hash, expected_size=None):
    """Read installed regular bytes without following the final path or parents."""
    path = Path(path)
    for parent in reversed(path.parents):
        if parent.is_symlink():
            raise RuntimeHold("linked installed path ancestor: " + str(parent))
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK)
        try:
            info = os.fstat(fd)
            if (not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_gid != 0
                    or info.st_nlink != 1 or info.st_mode & 0o022):
                raise RuntimeHold("installed object is not immutable root-owned regular file: " + str(path))
            if (expected_size is not None and info.st_size != expected_size):
                raise RuntimeHold("installed file length differs: " + str(path))
            if info.st_size > 512 * 1024 * 1024 or info.st_size == 0:
                raise RuntimeHold("unbounded or empty installed file: " + str(path))
            h = hashlib.sha256()
            remaining = info.st_size
            while remaining:
                chunk = os.read(fd, min(1024 * 1024, remaining))
                if not chunk:
                    raise RuntimeHold("installed byte read truncated: " + str(path))
                h.update(chunk)
                remaining -= len(chunk)
            if h.hexdigest() != expected_hash:
                raise RuntimeHold("installed SHA256 differs: " + str(path))
            return info
        finally:
            os.close(fd)
    except (OSError, ValueError) as error:
        raise RuntimeHold("cannot verify installed bytes: " + str(path)) from error


def _retained_tree_inventory(root):
    """Inventory every retained regular byte; reject links or writable roots.

    The rollback image is an independent byte-preserved directory snapshot,
    not just a recorded digest or a link to the selected live runtime.
    """
    root = Path(root)
    if root.is_symlink() or not root.is_dir():
        raise RuntimeHold("rollback runtime directory is absent or linked")
    for parent in reversed(root.parents):
        if parent.is_symlink():
            raise RuntimeHold("linked rollback runtime ancestor")
    inventory = []
    for current, directories, files in os.walk(root, followlinks=False):
        directories.sort()
        files.sort()
        current = Path(current)
        for directory in [current] + [current / name for name in directories]:
            info = directory.lstat()
            if (not stat.S_ISDIR(info.st_mode) or info.st_uid != 0
                    or info.st_gid != 0 or info.st_mode & 0o022):
                raise RuntimeHold("rollback directory is not protected root-owned")
        inventory.append({"type": "directory",
                          "path": current.relative_to(root).as_posix(),
                          "mode": stat.S_IMODE(current.lstat().st_mode)})
        for name in files:
            file = current / name
            info = file.lstat()
            if (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1
                    or info.st_uid != 0 or info.st_gid != 0
                    or info.st_mode & 0o022 or info.st_size > 512 * 1024 * 1024):
                raise RuntimeHold("rollback has unsafe or linked file")
            data = file.read_bytes()
            if len(data) != info.st_size:
                raise RuntimeHold("rollback bytes changed during inventory")
            inventory.append({
                "type": "file", "path": file.relative_to(root).as_posix(),
                "mode": stat.S_IMODE(info.st_mode),
                "size": len(data), "sha256": hashlib.sha256(data).hexdigest(),
            })
    if not any(entry["type"] == "file" for entry in inventory):
        raise RuntimeHold("rollback runtime inventory is empty")
    return inventory


def _retained_tree_sha256(root):
    return _digest(_retained_tree_inventory(root))


def capture_installed_inventory(release_id, *, _profile=None):
    """Read-only, root-owned evidence from a *real* staged versioned runtime.

    Do not assume module/RECORD paths or invent installed hashes before they
    exist. The output is a candidate for separate immutable source/installer
    review; it is not an approved selection or compilation authorization.
    """
    if os.geteuid() != 0 or os.getegid() != 0:
        raise RuntimeHold("installed runtime inventory requires trusted root owner")
    if type(release_id) is not str or _ID.fullmatch(release_id) is None:
        raise RuntimeHold("invalid installed immutable version ID")
    root = Path(RELEASES) / release_id
    inventory = _retained_tree_inventory(root)
    required_modules = _module_suffixes(_profile)
    selected = {}
    for role, suffix in required_modules.items():
        matches = [record for record in inventory
                   if record["type"] == "file"
                   and record["path"].endswith(suffix.lstrip("/"))
                   and ("/" + record["path"]).endswith(suffix)]
        if len(matches) != 1:
            raise RuntimeHold("installed " + role + " is missing or ambiguous")
        selected[role] = matches[0]
    records = [record for record in inventory
               if record["type"] == "file"
               and record["path"].endswith(".dist-info/RECORD")]
    if not records:
        raise RuntimeHold("installed distribution RECORD absent")
    # The integrated 'zog' distribution may have one aggregate RECORD, while
    # separately packaged components have multiple RECORDs. Neither form
    # is presumed until exact installed bytes and dependency closure exist.
    pinned = _profile_pins(_profile)
    if _profile is not None:
        for role, expected in pinned["modules"].items():
            if any(selected[role][k] != v for k,v in expected.items()):
                raise RuntimeHold("captured critical module differs from pinned wheelhouse")
    return {
        "schema": "zog-first-fonts-staged-installed-inventory-v1",
        "release_id": release_id,
        "sources": pinned["sources"],
        **({"profile": _profile, "expected_wheelhouse_manifest_sha256": pinned["manifest_sha256"]}
           if _profile is not None else {}),
        "installed_tree_sha256": _digest(inventory),
        "modules": {
            role: {"path": str(root / file["path"]), "size": file["size"],
                   "sha256": file["sha256"]}
            for role, file in sorted(selected.items())
        },
        "records": [
            {"path": str(root / file["path"]), "size": file["size"],
             "sha256": file["sha256"]}
            for file in records
        ],
        "file_count": sum(entry["type"] == "file" for entry in inventory),
        "complete_runtime_inventory": inventory,
        "independently_reviewed": False,
        "execution_authorized": False,
        "fonts_lane_enabled": False,
    }


def verify_module_record_bindings(selection, *, _profile=None):
    """Verify each pinned critical module is attested inside its installed RECORD.

    A matching RECORD *file hash* alone is insufficient: a stale RECORD could
    describe different installed modules. Both combined Zog and distinct
    component distributions are supported, but partial/mixed records HOLD.
    """
    validate(selection, _profile=_profile)
    named = {entry["role"]: entry for entry in selection["files"]}
    aggregate = named.get("zog-record")
    for module_role, suffix in _module_suffixes(_profile).items():
        module = named[module_role]
        record_role = "zog-record" if aggregate else module_role.removesuffix("-module") + "-record"
        record = named[record_role]
        record_path = Path(record["path"])
        site = record_path.parent.parent
        module_path = Path(module["path"])
        try:
            relative = module_path.relative_to(site).as_posix()
        except ValueError as error:
            raise RuntimeHold(module_role + " is outside its distribution's site-packages") from error
        if not relative.endswith(suffix.lstrip("/")):
            raise RuntimeHold(module_role + " RECORD path is foreign")
        _read_fixed(record["path"], record["sha256"], record["size"])
        try:
            rows = list(csv.reader(io.StringIO(record_path.read_text(encoding="utf-8"))))
        except (OSError, UnicodeError, csv.Error) as error:
            raise RuntimeHold("cannot parse installed distribution RECORD") from error
        matches = [row for row in rows if row and row[0] == relative]
        encoded = base64.urlsafe_b64encode(
            bytes.fromhex(module["sha256"])).decode("ascii").rstrip("=")
        if (len(matches) != 1 or len(matches[0]) != 3
                or matches[0][1] != "sha256=" + encoded
                or matches[0][2] != str(module["size"])):
            raise RuntimeHold("installed " + module_role + " differs from distribution RECORD")
    if _profile == "fonts":
        # Bind the actual installed fifth module to its separately named RECORD.
        # Do not use the packaging runner's reference RECORD hash as a native hash.
        module = named["build-record-module"]
        _read_fixed(module["path"], module["sha256"], module["size"])
    return True


def _protected_predecessor_tree(path, *, scope):
    """Trusted local root custody, no directory or nested mount aliases."""
    path, scope = Path(path), Path(scope)
    if path != scope and not path.is_relative_to(scope):
        raise RuntimeHold("predecessor tree outside protected scope")
    try:
        for directory in (path, *path.parents):
            if directory.is_symlink():
                raise RuntimeHold("linked predecessor directory or ancestor")
            if directory == scope or directory.is_relative_to(scope):
                info = directory.lstat()
                if (not stat.S_ISDIR(info.st_mode) or info.st_uid != 0
                        or info.st_gid != 0 or info.st_mode & 0o022):
                    raise RuntimeHold("predecessor directory is not protected")
        # Reject mountpoints at or below each runtime, including bind mounts.
        # The containing storage root may itself be a legitimate mount.
        for line in Path("/proc/self/mountinfo").read_text().splitlines():
            fields = line.split()
            if len(fields) < 10 or "-" not in fields:
                raise RuntimeHold("invalid mount topology")
            mount = Path(re.sub(r"\\([0-7]{3})",
                                lambda m: chr(int(m[1], 8)), fields[4]))
            if mount == path or mount.is_relative_to(path):
                raise RuntimeHold("mounted or aliased predecessor runtime")
    except OSError as error:
        raise RuntimeHold("cannot establish protected predecessor directory custody") from error


def _verify_predecessor_receipt(selection):
    """Bind the actual preservation receipt to the externally reviewed selection.

    This never accepts a caller-provided receipt object or a guessed retiring
    path. The receipt is candidate-specific and remains unchanged on rollback.
    """
    rollback, comp, service = (selection[k] for k in ("rollback", "composition", "service"))
    old = Path(_predecessor_path(selection))
    candidate = Path(RELEASES) / selection["release_id"]
    backup = Path(ROLLBACK) / selection["release_id"]
    saved = Path(rollback["saved_runtime_root"])
    for path, scope in ((old, Path(RELEASES) if old.parent == Path(RELEASES) else old.parent),
                        (candidate, Path(RELEASES)), (saved, Path(ROLLBACK)),
                        (backup, Path(ROLLBACK))):
        _protected_predecessor_tree(path, scope=scope)
    if old.samefile(candidate) or old.samefile(saved) or candidate.samefile(saved):
        raise RuntimeHold("predecessor aliases candidate or rollback copy")
    path = backup / "preservation.json"
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
        try:
            st = os.fstat(fd)
            if (not stat.S_ISREG(st.st_mode) or st.st_uid != 0 or st.st_gid != 0
                    or st.st_nlink != 1 or st.st_mode & 0o022
                    or not 0 < st.st_size <= 1024 * 1024):
                raise RuntimeHold("unsafe protected preservation receipt")
            raw = os.read(fd, st.st_size + 1)
            current = path.lstat()
            if len(raw) != st.st_size or (st.st_dev, st.st_ino, st.st_mtime_ns, st.st_size) != (
                    current.st_dev, current.st_ino, current.st_mtime_ns, current.st_size):
                raise RuntimeHold("preservation receipt changed")
        finally:
            os.close(fd)
        if hashlib.sha256(raw).hexdigest() != rollback["preservation_sha256"]:
            raise RuntimeHold("preservation receipt differs from reviewed digest")
        receipt = json.loads(raw)
    except (OSError, ValueError, UnicodeError) as error:
        raise RuntimeHold("cannot read protected preservation receipt") from error
    expected = {"schema": "zog-compiler-controller-versioned-installer-v1",
                "release_id": selection["release_id"], "service": service["name"],
                "original_fragment": comp["original_fragment"],
                "original_dropins": comp["original_dropins"]}
    for key in ("original_runtime", "unit_sha256", "runtime_tree_sha256",
                "legacy_inventory_schema", "legacy_inventory_sha256", "python_interpreter_chain"):
        expected[key] = rollback[key]
    if (type(receipt) is not dict or set(receipt) != set(expected) |
            {"original_loaded_properties", "original_loaded_process_metadata"}
            or any(receipt[k] != value for k, value in expected.items())):
        raise RuntimeHold("foreign or mismatched predecessor preservation receipt")
    props = receipt["original_loaded_properties"]
    if (type(props) is not dict or set(props) != set(composition.KEYS)
            or type(receipt["original_loaded_process_metadata"]) is not dict):
        raise RuntimeHold("missing original manager evidence in preservation receipt")
    for key, wanted in comp["original_effective"].items():
        actual = props[key]
        if key in ("Requires", "After"):
            match = type(actual) is str and sorted(actual.split()) == sorted(wanted.split())
        else:
            match = actual == wanted
        if not match:
            raise RuntimeHold("predecessor receipt effective " + key + " differs")
    # The executable itself must be a regular file in the protected original
    # tree. Its bytes are included in the full legacy inventory below.
    exe = Path(comp["original_effective"]["ExecStart"][0]["path"])
    for parent in exe.parents:
        if parent == old:
            break
        if parent.is_symlink():
            raise RuntimeHold("linked original executable ancestor")
    try:
        st = exe.lstat()
    except OSError as error:
        raise RuntimeHold("original effective executable unavailable") from error
    if (not stat.S_ISREG(st.st_mode) or st.st_uid != 0 or st.st_gid != 0
            or st.st_nlink != 1 or st.st_mode & 0o022 or not st.st_mode & 0o111):
        raise RuntimeHold("original effective executable is not protected executable")
    return str(old)


def inspect_restored(selection, *, _profile=None):
    """Read restored original service with the exact transaction guard retained.

    Caller holds the installer transaction lock and keeps the service inactive.
    No guard removal, startup authorization or service mutation occurs.
    """
    if _profile is None:
        raise RuntimeHold("guarded restoration requires a fixed release profile")
    return inspect_installed(selection, phase="restored", transaction_guard=True,
                             _profile=_profile)


def inspect_installed(selection, *, phase="staged", transaction_guard=False, _profile=None):
    """Read only. Require old unit live before switch, selected unit after switch.

    This function does not run systemctl, create a unit, switch its target,
    start/stop a service or authorize a build.
    """
    validate(selection, _profile=_profile)
    if phase not in ({"staged", "selected", "restored"} if _profile is not None else {"staged", "selected"}):
        raise RuntimeHold("unknown service selection phase")
    if (type(transaction_guard) is not bool or (transaction_guard and phase == "staged")
            or (phase == "restored" and not transaction_guard)):
        raise RuntimeHold("invalid persistent startup guard inspection phase")
    original_phase = phase != "selected"
    predecessor = _verify_predecessor_receipt(selection) if _profile is not None else None
    service, rollback = selection["service"], selection["rollback"]
    _read_fixed(service["staged_unit"], service["staged_sha256"])
    old = _read_fixed(rollback["saved_unit"], rollback["unit_sha256"])
    current = _read_fixed(service["active_unit"], rollback["unit_sha256"]
                          if original_phase else service["staged_sha256"])
    if (old.st_dev, old.st_ino) == (current.st_dev, current.st_ino):
        raise RuntimeHold("rollback unit hardlinked to active service")
    try:
        original = legacy_rollback.inventory(Path("/"), rollback["original_runtime"])
        saved = legacy_rollback.inventory(Path("/"), rollback["saved_runtime_root"])
        if original != saved or (
            original["tree_sha256"] != rollback["runtime_tree_sha256"] or
            original["inventory_sha256"] != rollback["legacy_inventory_sha256"] or
            original["python_interpreter_chain"] != rollback["python_interpreter_chain"]):
            raise RuntimeHold("retained previous runtime or Python chain differs")
    except legacy_rollback.LegacyHold as error:
        raise RuntimeHold(str(error)) from error
    comp = selection["composition"]
    original_dir = Path(service["active_unit"] + ".d")
    staged_dir = Path(service["staged_unit"] + ".d")
    saved_dir = Path(rollback["saved_unit"] + ".d")
    try:
        composition.verify_fragment(service["staged_unit"], comp["selected_fragment"])
        composition.verify_fragment(rollback["saved_unit"], {
            **comp["original_fragment"], "path": rollback["saved_unit"]})
        composition.verify_fragment(service["active_unit"], (
            comp["original_fragment"] if original_phase else
            {**comp["selected_fragment"], "path": service["active_unit"]}))
        composition.verify(staged_dir, comp["selected_dropins"])
        composition.verify(saved_dir, comp["original_dropins"])
        selected_original = comp[
            "original_dropins" if original_phase else "selected_dropins"]
        if transaction_guard:
            guard = composition.verify_transaction_guard(
                original_dir, selection["release_id"])
            expected_active = sorted([*selected_original, guard],
                                     key=lambda item: item["name"])
            composition.verify(original_dir, expected_active)
        else:
            composition.verify(original_dir, selected_original)
        # Compare the configured executable, complete argv, *and* stable
        # execution flags for both ExecStart and ExecStartPre. The source
        # composition has already been hash/ownership checked above.
        selected_dropin_bytes = [
            (staged_dir / entry["name"]).read_bytes()
            for entry in comp["selected_dropins"]]
        composition.verify_composed(
            Path(service["staged_unit"]).read_bytes(),
            selected_dropin_bytes, comp["selected_effective"])
        original_dropin_bytes = [
            (saved_dir / entry["name"]).read_bytes()
            for entry in comp["original_dropins"]]
        composition.verify_composed(
            Path(rollback["saved_unit"]).read_bytes(),
            original_dropin_bytes, comp["original_effective"])
        # Independent issuer persistence check: retain original protected
        # prestart checks, read-only mounts and backing mount dependencies
        # across the selected unit. The issuer's private storage remains
        # a separate native acceptance boundary.
        original_issuer_path = saved_dir / issuer_persistence.ISSUER_DROPIN
        selected_issuer_path = staged_dir / issuer_persistence.ISSUER_DROPIN
        has_issuer = service["name"] == issuer_persistence.COMPILER_UNIT or (
            issuer_persistence.ISSUER_DROPIN in {
                entry["name"] for entry in
                [*comp["original_dropins"], *comp["selected_dropins"]]
            })
        issuer_report = issuer_persistence.verify(
            selection,
            original_issuer_path.read_bytes() if has_issuer and original_issuer_path.is_file() else None,
            selected_issuer_path.read_bytes() if has_issuer and selected_issuer_path.is_file() else None,
            _verified_retiring_runtime=predecessor,
        )
        loaded_evidence = None
        if _profile is not None or service["active_unit"].startswith("/etc/systemd/system/"):
            loaded_evidence = composition.verify_loaded(
                service["name"], fragment=service["active_unit"],
                names=[entry["name"] for entry in
                       (expected_active if transaction_guard else
                        comp["original_dropins" if original_phase
                             else "selected_dropins"])],
                expected=comp["original_effective" if original_phase
                              else "selected_effective"])
    except (composition.CompositionHold,
            issuer_persistence.IssuerPersistenceHold) as error:
        raise RuntimeHold(str(error)) from error
    unit = Path(service["staged_unit"]).read_bytes()
    commands = [line for line in unit.splitlines()
                if line.strip().startswith(b"ExecStart=")]
    if len(commands) != 1 or commands[0] != (
            b"ExecStart=" + service["exec_start"].encode("utf-8")):
        raise RuntimeHold("installed controller ExecStart differs from selected release")
    executable = [f for f in selection["files"]
                  if f["path"] == service["exec_start"]]
    if len(executable) != 1:
        raise RuntimeHold("selected ExecStart executable absent from installed-byte inventory")
    for item in selection["files"]:
        _read_fixed(item["path"], item["sha256"], item["size"])
    verify_module_record_bindings(selection, _profile=_profile)
    selected_root = RELEASES + "/" + selection["release_id"]
    if _retained_tree_sha256(selected_root) != selection["installed_tree_sha256"]:
        raise RuntimeHold("selected full installed tree differs from reviewed bytes")
    # Full selected and retained runtime tree bytes are independently read
    # back, in addition to each named module/RECORD and service unit.
    return {"schema": _profile_pins(_profile)["schema"], "status": "installed-byte-selection-verified",
            "phase": phase, "release_id": selection["release_id"],
            "selection_sha256": selection_sha256(selection, _profile=_profile),
            "source_revisions": {k: v["revision"] for k, v in selection["sources"].items()},
            "rollback_preserved": True, "fonts_lane_enabled": False,
            **({"predecessor_runtime": predecessor,
                "preservation_sha256": rollback["preservation_sha256"]} if _profile is not None else {}),
            "startup_guard_verified": transaction_guard,
            "issuer_persistence": issuer_report,
            # systemd PID, timing and exit status are dynamic readback,
            # explicitly outside the approved selection SHA256.
            "manager_process_metadata": (
                loaded_evidence["process_metadata"] if loaded_evidence else None),
            "child_identity_verified": False, "execution_authorized": False}


def _protected_root_control_record(path, state_root):
    """Load only the installed root owner's durable, immutable peer-bound job.

    A caller-provided peer UID/GID or a JSON object with a 'trusted' flag is
    never sufficient: the compiler owner authenticates SO_PEERCRED and stores
    it in these protected schema-2 registration/job records. The *selected*
    root-control source and installed tree are independently pinned by the
    versioned runtime selection.
    """
    root = Path(state_root)
    path = Path(path)
    if not path.is_relative_to(root) or path == root:
        raise RuntimeHold("untrusted root-control record location")
    for parent in (root, *reversed(path.parents)):
        if parent == Path("/") or not parent.is_relative_to(root):
            continue
        try:
            mode = parent.lstat()
        except OSError as error:
            raise RuntimeHold("root-control evidence directory missing") from error
        if (not stat.S_ISDIR(mode.st_mode) or mode.st_uid != 0
                or mode.st_gid != 0 or mode.st_mode & 0o022):
            raise RuntimeHold("root-control evidence directory not root-protected")
    try:
        fd = os.open(path, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW)
        try:
            before = os.fstat(fd)
            if (not stat.S_ISREG(before.st_mode) or before.st_uid != 0
                    or before.st_gid != 0 or before.st_mode & 0o022
                    or before.st_nlink != 1
                    or not 0 < before.st_size <= 1024 * 1024):
                raise RuntimeHold("root-control peer record is not protected")
            raw = os.read(fd, before.st_size + 1)
            after = os.fstat(fd)
            if len(raw) != before.st_size or (
                    before.st_ino, before.st_dev, before.st_size, before.st_mtime_ns
            ) != (after.st_ino, after.st_dev, after.st_size, after.st_mtime_ns):
                raise RuntimeHold("root-control peer record changed during inspection")
        finally:
            os.close(fd)
    except OSError as error:
        raise RuntimeHold("authenticated root-control peer record unavailable") from error
    try:
        result = json.loads(raw)
    except (ValueError, UnicodeError) as error:
        raise RuntimeHold("root-control peer record is malformed") from error
    if type(result) is not dict:
        raise RuntimeHold("root-control peer record is not an object")
    return result


def _root_control_peer_evidence(*, project_root, build_root_id, job_id,
                                unit_cgroup):
    """Resolve the peer ONLY from root-owned root-control records, not SSM.

    The accepted root-control source binds each record to kernel SO_PEERCRED,
    so there is no peer selector in either request or this inspector API.
    """
    if os.geteuid() != 0 or os.getegid() != 0:
        raise RuntimeHold("trusted root-control peer inspection requires Host root")
    project = _path(project_root, "selected Project path")
    if (type(build_root_id) is not str or re.fullmatch(r"[0-9a-f]{32}", build_root_id) is None
            or type(job_id) is not str or re.fullmatch(r"[0-9a-f]{32}", job_id) is None):
        raise RuntimeHold("missing root-control operation identity")
    root = Path(ROOT_CONTROL_BUILD_STATE)
    # Project name is normalized at the call boundary; this MUST be the
    # already-selected canonical Project, not an arbitrary caller-provided
    # path inside a second Project.
    try:
        selected = Path(project).resolve(strict=True)
    except OSError as error:
        raise RuntimeHold("selected root-control Project is unavailable") from error
    if str(selected) != project:
        raise RuntimeHold("root-control Project path is redirected")
    area = root / hashlib.sha256(project.encode("utf-8")).hexdigest() / build_root_id
    registration = _protected_root_control_record(area / "registration.json", root)
    job = _protected_root_control_record(area / "jobs" / (job_id + ".json"), root)
    if (registration.get("schema") != 2
            or registration.get("resource_id") != build_root_id
            or registration.get("state") != "ready"
            or job.get("schema") != 2
            or job.get("job_id") != job_id
            or type(job.get("request")) is not dict
            or job["request"].get("build_root_id") != build_root_id
            or type(job.get("unit_name")) is not str
            or job["unit_name"] not in unit_cgroup.split("/")):
        raise RuntimeHold("root-control registration/job does not bind selected unit")
    identity = registration.get("execution_identity")
    if (type(identity) is not dict or set(identity) != {"uid", "gid"}
            or job.get("execution_identity") != identity):
        raise RuntimeHold("root-control authenticated peer/job identity mismatch")
    uid, gid = identity["uid"], identity["gid"]
    if (type(uid) is not int or type(gid) is not int
            or not 0 <= uid < 2**31 or not 0 <= gid < 2**31
            or (uid == 0) != (gid == 0)):
        raise RuntimeHold("invalid kernel-authenticated root-control peer identity")
    # Root-control must have rejected request-supplied identity overrides.
    forbidden = {"uid", "gid", "user", "group", "User", "Group",
                 "execution_user_id", "execution_group_id",
                 "build_uid", "build_gid", "execution_identity"}
    if forbidden & set(job["request"]):
        raise RuntimeHold("root-control build request contains identity selectors")
    return {"uid": uid, "gid": gid,
            "build_root_id": build_root_id, "job_id": job_id,
            "unit_name": job["unit_name"],
            "source": "root-control-protected-peer-bound-records-v2"}


def inspect_child_identity(selection, *, project_root, build_root_id, job_id,
                           pid, unit_cgroup, proc_root="/proc", _profile=None):
    """Inspect the actual child using root-control's protected peer binding.

    No caller-supplied peer UID/GID, identity selector or 'trusted' boolean.
    Only the trusted Host root can read the root-control saved schema-2 peer
    binding selected by the pinned, installed controller. This function does
    not authorize execution, create a build, or change the Fonts lane.
    """
    validate(selection, _profile=_profile)
    if _profile == "r5":
        raise RuntimeHold("R5 profile is release recovery only, not child execution")
    if (type(pid) is not int or pid <= 1
            or type(unit_cgroup) is not str or not unit_cgroup.startswith("/")
            or ".." in unit_cgroup.split("/") or not unit_cgroup.endswith(".service")):
        raise RuntimeHold("missing child process or authenticated unit binding")
    owner = _root_control_peer_evidence(
        project_root=project_root, build_root_id=build_root_id,
        job_id=job_id, unit_cgroup=unit_cgroup)
    peer_uid, peer_gid = owner["uid"], owner["gid"]
    proc = Path(proc_root) / str(pid)
    def read():
        status = (proc / "status").read_text()
        values = {}
        for line in status.splitlines():
            if line.startswith("Uid:") or line.startswith("Gid:"):
                key, body = line.split(":", 1)
                nums = body.strip().split()
                if len(nums) != 4 or not all(v.isdigit() for v in nums):
                    raise RuntimeHold("unusable kernel child credential readback")
                values[key] = tuple(map(int, nums))
        if set(values) != {"Uid", "Gid"}:
            raise RuntimeHold("missing kernel child UID/GID")
        stat_line = (proc / "stat").read_text()
        right = stat_line.rfind(")")
        if right < 0 or not stat_line[:right].startswith(str(pid) + " ("):
            raise RuntimeHold("child process stat identity differs")
        fields = stat_line[right + 1:].split()
        if len(fields) <= 19 or not fields[19].isdigit():
            raise RuntimeHold("missing kernel child start time")
        cgroups = (proc / "cgroup").read_text().splitlines()
        if not any(line.split(":", 2)[-1] == unit_cgroup
                   for line in cgroups if line.count(":") == 2):
            raise RuntimeHold("child cgroup differs from authenticated systemd unit")
        return values, fields[19]
    try:
        first, started = read()
        second, started_again = read()
    except OSError as error:
        raise RuntimeHold("cannot observe live compiler child") from error
    if first != second or started != started_again:
        raise RuntimeHold("compiler child identity changed during observation")
    uid, gid = first["Uid"][1], first["Gid"][1]
    if (any(value != peer_uid for value in first["Uid"])
            or any(value != peer_gid for value in first["Gid"])):
        raise RuntimeHold("actual compiler child is not bound to authenticated root-control peer")
    return {"schema": "zog-fonts-inherited-child-observation-v2",
            "status": "kernel-child-identity-verified",
            "selection_sha256": selection_sha256(selection, _profile=_profile),
            "pid": pid, "start_time_ticks": started,
            "real_uid": first["Uid"][0], "effective_uid": uid,
            "saved_uid": first["Uid"][2], "fs_uid": first["Uid"][3],
            "real_gid": first["Gid"][0], "effective_gid": gid,
            "saved_gid": first["Gid"][2], "fs_gid": first["Gid"][3],
            "peer_uid": peer_uid, "peer_gid": peer_gid,
            "root_identity_observed": uid == 0 and gid == 0,
            "unit_cgroup": unit_cgroup,
            "peer_evidence": owner,
            "execution_authorized": False}
