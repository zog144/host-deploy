"""Read one existing Task C journal event using the selected Gateway Python.

No AWS client, send, cancel, service activation, or fallback Python path.
Run with the installed service interpreter and its effective environment.
"""
import argparse
import base64
import hashlib
import importlib.metadata as metadata
import json
import os
from pathlib import Path
import stat
import sys


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def installed_module(module, distribution, prefix):
    path = Path(module.__file__).resolve(strict=True)
    require(path.is_relative_to(prefix), "module outside selected runtime")
    dist = metadata.distribution(distribution)
    entries = [entry for entry in dist.files or ()
               if Path(dist.locate_file(entry)).resolve() == path]
    require(len(entries) == 1, "module not uniquely listed in installed RECORD")
    entry = entries[0]
    raw = path.read_bytes()
    digest = hashlib.sha256(raw).digest()
    require(entry.hash is not None and entry.hash.mode == "sha256"
            and entry.hash.value == base64.urlsafe_b64encode(digest).decode().rstrip("=")
            and entry.size == len(raw), "installed RECORD differs")
    return path, raw, digest.hex()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--prefix", required=True)
    parser.add_argument("--operation", required=True)
    parser.add_argument("--request-sha256", required=True)
    parser.add_argument("--command-id", required=True)
    parser.add_argument("--journal-blob", required=True)
    args = parser.parse_args()
    prefix = Path(args.prefix).resolve(strict=True)
    require(Path(sys.prefix).resolve() == prefix and sys.prefix != sys.base_prefix,
            "not the selected isolated venv")
    require(os.geteuid() == os.getegid() == 0, "wrong Gateway service identity")
    from zog.host_deploy.gateway import consumer
    from zog.root_control import task_c_trusted_host as journal
    gateway_path, _, gateway_sha = installed_module(consumer, "host-deploy", prefix)
    reader_path, reader_bytes, reader_sha = installed_module(journal, "root-control", prefix)
    blob = hashlib.sha1(b"blob " + str(len(reader_bytes)).encode() + b"\0" + reader_bytes).hexdigest()
    require(blob == args.journal_blob, "journal reader differs from approved source")
    require(journal.DEFAULT_DIRECTORY == "/var/lib/zog-task-c/operations",
            "unexpected journal directory")
    directory = Path(journal.DEFAULT_DIRECTORY)
    lock = (directory / ".lock").lstat()
    require(stat.S_ISREG(lock.st_mode) and lock.st_uid == lock.st_gid == 0
            and stat.S_IMODE(lock.st_mode) == 0o600 and lock.st_nlink == 1,
            "existing protected lock required")
    reader = journal.LocalTaskCJournal()
    try:
        intent, event, cancellation = reader.inspect(args.operation)
    finally:
        reader.close()
    require(type(intent) is dict and intent.get("schema") == journal.SCHEMA
            and intent.get("operation_id") == args.operation
            and intent.get("request_sha256") == args.request_sha256,
            "missing or mismatched original intent")
    require(type(event) is dict and event.get("schema") == journal.RESULT_SCHEMA
            and event.get("operation_id") == args.operation
            and event.get("request_sha256") == args.request_sha256
            and event.get("command_id") == args.command_id,
            "missing or mismatched command event")
    require(cancellation is None or (type(cancellation) is dict
            and cancellation.get("schema") == journal.CANCEL_SCHEMA
            and cancellation.get("operation_id") == args.operation),
            "foreign cancellation record")
    current_lock = (directory / ".lock").lstat()
    require((lock.st_dev, lock.st_ino) == (current_lock.st_dev, current_lock.st_ino),
            "journal lock replaced")
    print("ZOG_GATEWAY_INSTALLED_JOURNAL_READBACK_V1 " + json.dumps({
        "operation_id": args.operation, "command_id": args.command_id,
        "request_sha256": args.request_sha256, "prefix": str(prefix),
        "gateway_module": str(gateway_path), "gateway_sha256": gateway_sha,
        "reader_module": str(reader_path), "reader_sha256": reader_sha,
        "reader_git_blob": blob, "uid": os.geteuid(), "gid": os.getegid(),
        "cancel_record_present": cancellation is not None,
        "execution_authorized": False,
    }, sort_keys=True), flush=True)


if __name__ == "__main__":
    main()
