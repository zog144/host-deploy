"""Fixed read-only release observer derived from accepted PR64 (1ed57d4).

The original no-follow selected-Project custody reader is retained. No producer
or controller import, command execution or mutation occurs in this helper.
"""
import shlex

# Standard-library-only source executed through the existing authorized read route.
_OBSERVER = r"""
import hashlib
import json
import os
from pathlib import Path
import re
import stat

OP = re.compile(r"[0-9a-f]{32}")
REV = re.compile(r"[0-9a-f]{40}")
RESULT_SCHEMA = "image-build-remote-result-v1"
OBSERVATION_SCHEMA = "host-deploy-project-current-observation-v1"
FIXED_TARGETS = ["libpng-final", "freetype-final", "fontconfig-final"]
GENERATION = re.compile(r"[0-9a-f]{64}")
ATTEMPT = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,127}")

def unique_pairs(pairs):
    value = {}
    for key, item in pairs:
        if key in value:
            raise ValueError("duplicate Project evidence key")
        value[key] = item
    return value


def digest(value):
    return hashlib.sha256(json.dumps(
        value, sort_keys=True, separators=(",", ":"), allow_nan=False
    ).encode("ascii")).hexdigest()


def _checked_directory(parent_fd, name):
    '''Open one named directory, binding no-follow lstat to the opened inode.'''
    info = os.stat(name, dir_fd=parent_fd, follow_symlinks=False)
    if not stat.S_ISDIR(info.st_mode):
        raise ValueError("selected Project ancestor is not a directory")
    fd = os.open(name, os.O_RDONLY | os.O_DIRECTORY |
                 os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=parent_fd)
    opened = os.fstat(fd)
    if ((info.st_dev, info.st_ino, info.st_mode, info.st_uid, info.st_gid)
            != (opened.st_dev, opened.st_ino, opened.st_mode,
                opened.st_uid, opened.st_gid)):
        os.close(fd)
        raise ValueError("selected Project ancestor changed during open")
    return fd, opened


def _opened_project(project):
    '''Anchor the complete absolute ancestry at the filesystem root.'''
    fd = os.open("/", os.O_RDONLY | os.O_DIRECTORY |
                 os.O_NOFOLLOW | os.O_CLOEXEC)
    ancestors = [os.fstat(fd)]
    try:
        for component in project.parts[1:]:
            next_fd, metadata = _checked_directory(fd, component)
            os.close(fd)
            fd = next_fd
            ancestors.append(metadata)
        project_stat = ancestors[-1]
        uid = project_stat.st_uid
        if os.geteuid() not in (0, uid):
            raise ValueError("observer identity differs from selected Project")
        # /tmp's root-owned sticky traversal is permitted in disposable
        # source tests; on a native Host, all other ancestors must be
        # non-writable by group and other. No symlink is permitted anywhere.
        for metadata in ancestors:
            sticky_root = (metadata.st_uid == 0
                           and stat.S_IMODE(metadata.st_mode) == 0o1777)
            if (metadata.st_uid not in (0, uid)
                    or (metadata.st_mode & 0o022 and not sticky_root)):
                raise ValueError("selected Project ancestor custody is unsafe")
        return fd, project_stat
    except BaseException:
        os.close(fd)
        raise


def observe(project, operation_id, expected_pipeline_id):
    project = Path(project)
    if (not project.is_absolute() or not OP.fullmatch(operation_id)
            or type(expected_pipeline_id) is not str
            or not OP.fullmatch(expected_pipeline_id)):
        raise ValueError("invalid selected Project or operation identity")
    project_fd, root_metadata = _opened_project(project)
    project_owner_uid = root_metadata.st_uid
    observer_uid = os.geteuid()
    allowed_evidence_uids = {project_owner_uid}
    if observer_uid == 0:
        allowed_evidence_uids.add(0)

    def read(path, maximum=1048576):
        try:
            relative = path.relative_to(project)
        except ValueError as error:
            raise ValueError("observation escaped selected Project") from error
        if not relative.parts:
            raise ValueError("observation requires an evidence file")
        current_fd = os.dup(project_fd)
        try:
            for part in relative.parts[:-1]:
                try:
                    next_fd, info = _checked_directory(current_fd, part)
                except FileNotFoundError:
                    return None
                if info.st_uid not in allowed_evidence_uids or info.st_mode & 0o022:
                    os.close(next_fd)
                    raise ValueError("unsafe selected Project evidence custody: directory")
                os.close(current_fd)
                current_fd = next_fd
            name = relative.parts[-1]
            try:
                expected = os.stat(name, dir_fd=current_fd, follow_symlinks=False)
            except FileNotFoundError:
                return None
            if (not stat.S_ISREG(expected.st_mode)
                    or expected.st_uid not in allowed_evidence_uids
                    or expected.st_mode & 0o022 or expected.st_nlink != 1
                    or not 0 < expected.st_size <= maximum):
                raise ValueError("unsafe selected Project evidence custody: file")
            fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW |
                         os.O_NONBLOCK | os.O_CLOEXEC, dir_fd=current_fd)
            try:
                before = os.fstat(fd)
                if ((before.st_dev, before.st_ino, before.st_uid, before.st_gid,
                     before.st_mode, before.st_nlink, before.st_size)
                        != (expected.st_dev, expected.st_ino, expected.st_uid,
                            expected.st_gid, expected.st_mode,
                            expected.st_nlink, expected.st_size)):
                    raise ValueError("selected Project evidence inode changed")
                raw = os.read(fd, maximum + 1)
                after = os.fstat(fd)
                named = os.stat(name, dir_fd=current_fd, follow_symlinks=False)
                if (len(raw) != before.st_size
                        or (before.st_dev, before.st_ino, before.st_size,
                            before.st_mtime_ns) !=
                           (after.st_dev, after.st_ino, after.st_size,
                            after.st_mtime_ns)
                        or (named.st_dev, named.st_ino, named.st_mode,
                            named.st_uid, named.st_gid) !=
                           (before.st_dev, before.st_ino, before.st_mode,
                            before.st_uid, before.st_gid)):
                    raise ValueError("Project-current evidence changed during readback")
                value = json.loads(raw, object_pairs_hook=unique_pairs)
                if type(value) is not dict:
                    raise ValueError("Project-current evidence must be an object")
                return value
            finally:
                os.close(fd)
        finally:
            os.close(current_fd)

    try:
        gateway = project / "gateway-requests" / operation_id / "request.json"
        op = project / "state/image-build/remote-operations" / operation_id
        pipeline_path = project / "state/image-build/pipelines" / expected_pipeline_id / "pipeline.json"
        paths = {"request": gateway, "producer_request": op / "request.json",
                 "binding": op / "binding.json", "pipeline": pipeline_path,
                 "result": op / "result.json"}
        records = {name: read(path) for name, path in paths.items()}
        if any(value is None for value in records.values()):
            raise ValueError("required original Project evidence is missing")
        pipeline = records["pipeline"]
        attempts = pipeline.get("attempts")
        if (type(attempts) is not dict or not attempts or len(attempts) > 24
                or any(type(x) is not str or not ATTEMPT.fullmatch(x)
                       for x in attempts.values())
                or len(set(attempts.values())) != len(attempts)):
            raise ValueError("released pipeline attempt identities differ")
        attempt_paths = {aid: project / "state/image-build/attempts" / aid / "status.json"
                         for aid in attempts.values()}
        statuses = {aid: read(path, 131072) for aid, path in attempt_paths.items()}
        if any(value is None for value in statuses.values()):
            raise ValueError("required released attempt evidence is missing")
        # Match a single stable observation across all files, not just the
        # pipeline. Existing operator writer exclusion remains required.
        if (any(read(path) != records[name] for name, path in paths.items())
                or any(read(path, 131072) != statuses[aid]
                       for aid, path in attempt_paths.items())):
            raise ValueError("Project release evidence changed during readback")
        check_fd, check_stat = _opened_project(project)
        try:
            if (check_stat.st_dev, check_stat.st_ino, check_stat.st_uid,
                    check_stat.st_mode) != (root_metadata.st_dev, root_metadata.st_ino,
                    root_metadata.st_uid, root_metadata.st_mode):
                raise ValueError("selected Project changed during observation")
        finally:
            os.close(check_fd)
        # Retain only the authoritative identity/status projection and full
        # canonical record digests, never error messages, policy or recipes.
        report = {
            "schema": "host-deploy-historical-project-release-observation-v1",
            "project_root": str(project), "project_owner_uid": project_owner_uid,
            "request_id": operation_id, "pipeline_id": expected_pipeline_id,
            "evidence_source": "local-selected-project", "mutation": False,
            "execution_authorized": False,
            "request": records["request"], "producer_request": records["producer_request"],
            "binding": records["binding"],
            "pipeline": {key: pipeline.get(key) for key in
                         ("schema", "pipeline_id", "owner", "operation", "arguments",
                          "attempts", "released", "status")},
            "attempt_statuses": statuses,
            "result": {key: records["result"][key] for key in
                       ("schema", "operation_id", "operation_type", "source_repository",
                        "source_revision", "pipeline_id", "status", "terminal_outcome",
                        "uncertainty", "attempt_ids")},
            "record_sha256": {name: digest(value) for name, value in records.items()},
        }
        report["record_sha256"]["attempt_statuses"] = {
            aid: digest(value) for aid, value in statuses.items()}
        report["evidence_sha256"] = digest(report)
        if len(json.dumps(report, sort_keys=True, separators=(",", ":"),
                          allow_nan=False).encode("ascii")) > 16000:
            raise ValueError("bounded Project release observation exceeds limit")
        return report
    finally:
        os.close(project_fd)
"""


def script(project_root, python_executable, request_id, pipeline_id):
    code = (_OBSERVER + '\nimport sys\n'
            'print(json.dumps(observe(sys.argv[1], sys.argv[2], sys.argv[3]), '
            'sort_keys=True, separators=(",", ":"), allow_nan=False))\n')
    return " ".join(shlex.quote(x) for x in (
        python_executable, "-I", "-B", "-c", code, project_root, request_id, pipeline_id))
