"""Trusted local owner authority for the initial single-Project migration.

No controller grant publisher. All operations require an externally maintained
writer fence. The fixed installation verifier integration is deliberately
fail-closed until the independently reviewed Host-install executable exists.
"""
import argparse
from contextlib import contextmanager
import fcntl
import hashlib
import json
import os
import pwd
from pathlib import Path
import re
import stat
import subprocess
import tempfile

ROOT = Path("/etc/zog/compiler-adoption")
VERIFIER_MODULE = "zog.host_install.compiler_installation_evidence"
GRANTS = Path("/var/lib/zog/shared-build-approvals")
KIND = "zog-compiler-adoption-current-v1"
MAX = 32 * 1024 * 1024
ENV = {"PATH": "/usr/bin:/bin", "LANG": "C.UTF-8"}


class AuthorityError(RuntimeError):
    pass


def need(condition, message):
    if not condition:
        raise AuthorityError(message)


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True,
                      allow_nan=False).encode()


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def identity(value):
    return digest(canonical(value))


def hexid(value):
    need(isinstance(value, str) and re.fullmatch("[0-9a-f]{64}", value), "invalid identity")
    return value


def parse(raw):
    def pairs(items):
        out = {}
        for k, v in items:
            need(k not in out, "duplicate JSON field")
            out[k] = v
        return out
    def invalid(_):
        raise AuthorityError("nonfinite JSON")
    return json.loads(raw, object_pairs_hook=pairs, parse_constant=invalid)


def fields(value, keys):
    need(isinstance(value, dict) and set(value) == set(keys.split()), "unexpected record fields")


def boot():
    return Path("/proc/sys/kernel/random/boot_id").read_text().strip()


def trusted(st, directory):
    need(st.st_uid == 0 and not st.st_mode & 0o022
         and (stat.S_ISDIR(st.st_mode) if directory else stat.S_ISREG(st.st_mode))
         and (directory or st.st_nlink == 1), "unprotected authority path")


def directory(path):
    path = Path(path)
    need(path.is_absolute() and path.resolve() == path, "noncanonical authority path")
    fd = os.open("/", os.O_RDONLY | os.O_DIRECTORY)
    try:
        trusted(os.fstat(fd), True)
        for part in path.parts[1:]:
            nxt = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=fd)
            os.close(fd)
            fd = nxt
            trusted(os.fstat(fd), True)
        return fd
    except BaseException:
        os.close(fd)
        raise


def stamp(st):
    return (st.st_dev, st.st_ino, st.st_uid, st.st_gid, st.st_mode,
            st.st_nlink, st.st_size, st.st_mtime_ns, st.st_ctime_ns)


def protected(path, maximum=MAX):
    path = Path(path)
    need(path.is_absolute() and path.resolve() == path, "noncanonical protected file")
    parent = directory(path.parent)
    try:
        fd = os.open(path.name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=parent)
        with os.fdopen(fd, "rb") as stream:
            before = os.fstat(stream.fileno())
            trusted(before, False)
            need(before.st_size <= maximum, "protected file too large")
            raw = stream.read(maximum + 1)
            need(len(raw) == before.st_size and stamp(before) == stamp(os.fstat(stream.fileno()))
                 == stamp(os.stat(path.name, dir_fd=parent, follow_symlinks=False)),
                 "protected file changed")
            return raw
    finally:
        os.close(parent)


def bound(ref, maximum=MAX):
    fields(ref, "path sha256")
    raw = protected(ref["path"], maximum)
    need(digest(raw) == hexid(ref["sha256"]), "protected bytes differ")
    return raw


def pair(value):
    need(isinstance(value, list) and len(value) == 2
         and all(type(n) is int and 0 < n < 2**31 for n in value),
         "explicit nonroot UID:GID required")
    return value


class Authority:
    # Path override is only for disposable unit fixtures. CLI always uses ROOT.
    def __init__(self, root=ROOT):
        need(os.geteuid() == 0 and os.getegid() == 0, "root custodian required")
        self.root = Path(root)
        fd = directory(self.root)
        os.close(fd)
        self.current = self.root / "current.json"
        self.current_installation = self.root / "current-installation.json"
        self.state = self.root / "authority-state.json"

    @contextmanager
    def locked(self):
        fd = os.open(self.root / "authority.lock", os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600)
        try:
            trusted(os.fstat(fd), False)
            need(stat.S_IMODE(os.fstat(fd).st_mode) == 0o600
                 and stamp(os.fstat(fd)) == stamp((self.root / "authority.lock").lstat()),
                 "foreign authority lock")
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError as exc:
                raise AuthorityError("authority busy; no runtime or service mutation permitted") from exc
            self.lease = fd
            yield
        finally:
            self.lease = None
            os.close(fd)

    def sync(self):
        fd = directory(self.root)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)

    def write(self, path, raw, mode=0o444, immutable=False):
        need(path.parent == self.root, "publication outside fixed authority")
        if os.path.lexists(path):
            old = protected(path)
            if immutable:
                need(old == raw, "conflicting immutable authority record")
                self.sync()
                return
        fd, tmp = tempfile.mkstemp(prefix=".authority-", dir=self.root)
        try:
            with os.fdopen(fd, "wb") as out:
                os.fchmod(out.fileno(), mode)
                out.write(raw)
                out.flush()
                os.fsync(out.fileno())
            if immutable:
                # No overwrite, even in the face of an unexpected writer.
                os.link(tmp, path)
                os.unlink(tmp)
            else:
                os.replace(tmp, path)
            self.sync()
        finally:
            if os.path.lexists(tmp):
                os.unlink(tmp)
                self.sync()

    def journal(self):
        if not os.path.lexists(self.state):
            need(not os.path.lexists(self.current), "orphan current selector")
            return None
        value = parse(protected(self.state))
        fields(value, "schema phase decision_sha256 decision receipt")
        need(value["schema"] == 1 and value["phase"] in
             ("pending", "promoting", "current", "invalidating", "invalidated"),
             "invalid authority state")
        hexid(value["decision_sha256"])
        # A visible rename may have lost its parent-directory barrier.
        self.sync()
        return value

    def save(self, journal, phase, receipt=None):
        value = dict(journal, phase=phase, receipt=receipt)
        self.write(self.state, canonical(value), mode=0o600)
        return value

    def installation(self, ref):
        selection = parse(bound(ref))
        need(selection["schema"] == 1
             and selection["kind"] == "zog-compiler-installation-selection-v1"
             and selection["current_installation"] == str(self.current_installation)
             and re.fullmatch("[0-9a-f]{32}", selection["epoch"]),
             "selected installation contract differs")
        pointer = dict(schema=1, kind="zog-compiler-current-installation-v1",
                       phase="current", host_id=selection["host_id"],
                       installation_id=selection["installation_id"], project_id=selection["project_id"],
                       boot_id=boot(), epoch=selection["epoch"], selection_sha256=ref["sha256"])
        return selection, pointer

    def select_installation(self, path, expected_sha):
        """Publish the existing PR76 pointer BEFORE evidence collection.

        This is not installation verification or approval. A separately
        selected exact observation window and actual writer fence are required.
        """
        with self.locked():
            journal = self.journal()
            need(journal is None or journal["phase"] == "invalidated",
                 "withdraw current adoption before installation selection")
            need(not os.path.lexists(self.current), "adoption selector still present")
            ref = dict(path=str(path), sha256=hexid(expected_sha))
            _, pointer = self.installation(ref)
            raw = canonical(pointer)
            if os.path.lexists(self.current_installation):
                need(protected(self.current_installation) == raw,
                     "withdraw prior installation selection first")
                self.sync()
            else:
                self.write(self.current_installation, raw)
            return pointer

    def validate(self, decision):
        fields(decision, "schema kind source_scope transfer_id destination_scope owner_selection "
               "generation approval_id approval provenance_config controller_config installation "
               "installation_selection package_dir interpreter verifier fence_reference")
        need(decision["schema"] == 1 and decision["kind"] == "zog-compiler-adoption-owner-decision-v1",
             "owner decision schema differs")
        aid = hexid(decision["approval_id"])
        approval = decision["approval"]
        kind = approval.get("kind")
        keys = "schema kind authority subject"
        if kind == "portable-generation-adoption-reapproval-v1":
            keys += " predecessor_approval_id predecessor_receipt"
            hexid(approval["predecessor_approval_id"])
            hexid(approval["predecessor_receipt"])
        fields(approval, keys)
        need(approval["schema"] == 1 and kind in ("portable-generation-adoption-approval-v1",
             "portable-generation-adoption-reapproval-v1") and identity(approval) == aid
             and isinstance(approval["authority"], str) and approval["authority"].strip(),
             "independent approval differs")
        subject = approval["subject"]
        need(hexid(subject["generation"]) == hexid(decision["generation"]), "selected generation differs")
        fields(decision["owner_selection"], "project_path project_owner state_path state_backing controller_peer")
        owner = decision["owner_selection"]
        pair(owner["project_owner"]); pair(owner["controller_peer"])
        need(Path(owner["state_path"]) == Path(owner["project_path"]) / "state"
             and subject["source_scope"] == decision["source_scope"]
             and subject["transfer_id"] == hexid(decision["transfer_id"])
             and subject["destination_scope"] == decision["destination_scope"]
             and subject["destination_owner"] == owner["project_owner"]
             and subject["controller_peer"] == owner["controller_peer"]
             and subject["installation"] == decision["installation"]
             and subject["purpose"] == "ordinary-compiler-input"
             and subject["consumption_policy"] == "development"
             and subject["backing"]["project"]["path"] == owner["project_path"]
             and subject["backing"]["state"]["path"] == owner["state_path"]
             and all(row["boot_id"] == boot() for row in subject["backing"].values()),
             "owner-selected adoption subject differs or stale boot")
        for key in ("package_dir",):
            p = Path(decision[key])
            need(p.is_absolute() and p.resolve() == p and p.is_dir(), "invalid selected package directory")
        prov = decision["provenance_config"]
        ctrl = decision["controller_config"]
        need([prov["host_id"], prov["project_id"]] == decision["destination_scope"]
             and ctrl["project_root"] == owner["project_path"], "selected configuration differs")
        desc = decision["installation"]
        fields(desc, "identity evidence_path evidence_sha256")
        selected, pointer = self.installation(decision["installation_selection"])
        need(protected(self.current_installation) == canonical(pointer),
             "current installation selection withdrawn or changed")
        need([selected["host_id"], selected["project_id"]] == decision["destination_scope"]
             and selected["installation_id"] == desc["identity"]
             and selected["owner_selection"] == owner
             and selected["runtime"]["interpreter"] == decision["interpreter"]["path"],
             "independently selected installation differs")
        fields(selected["configs"], "provenance controller")
        for role, key in (("provenance","provenance_config"),("controller","controller_config")):
            need(parse(bound(selected["configs"][role])) == decision[key],
                 "approved installed configuration bytes differ")
        summary = parse(bound({"path": desc["evidence_path"], "sha256": desc["evidence_sha256"]}, 1024*1024))
        need(summary["kind"] == "zog-compiler-destination-installation-evidence-v1"
             and summary["schema"] == 1 and summary["installation_id"] == desc["identity"]
             and [summary["host_id"], summary["project_id"]] == decision["destination_scope"]
             and summary["selection_sha256"] == decision["installation_selection"]["sha256"]
             and summary["owner_selection"] == owner and summary["boot_id"] == boot()
             and summary["purpose"] == "ordinary-compiler-input"
             and summary["result"] == "observed-matches-selected-installation"
             and summary["backing"] == {k:subject["backing"][k] for k in ("project","state")}
             and all(summary[k] is False for k in
                     ("execution_authorized","grant_authorized","native_compiler_accepted")),
             "installation evidence differs")
        need(set(summary["reports"]) == {"accounts","storage","runtime","services","journal","identity","fence"},
             "missing installation reports")
        for ref in summary["reports"].values():
            fields(ref, "path sha256 size")
            raw = bound({k: ref[k] for k in ("path","sha256")})
            need(type(ref["size"]) is int and len(raw) == ref["size"], "installation report size differs")
        record = summary["installation_record"]
        bound({k: record[k] for k in ("path","sha256")})
        bound(decision["interpreter"], 256*1024*1024)
        fields(decision["verifier"], "interpreter module")
        bound(decision["verifier"]["interpreter"], 256*1024*1024)
        bound(decision["verifier"]["module"], 64*1024*1024)
        need(isinstance(decision["fence_reference"], str) and decision["fence_reference"].strip(),
             "independent writer fence required")
        return aid

    def selector(self, decision, phase):
        aid = self.validate(decision)
        # The independently selected configuration paths were verified by
        # the collector before adoption. Do not copy them to new paths after
        # evidence capture; that would break the actual installation binding.
        selected, _ = self.installation(decision["installation_selection"])
        refs = {"approval": {"path": str(self.root / (aid + ".approval.json")),
                             "sha256": digest(canonical(decision["approval"]))},
                "provenance_config": selected["configs"]["provenance"],
                "controller_config": selected["configs"]["controller"]}
        return dict(schema=1, kind=KIND, phase=phase, boot_id=boot(),
                    state_path=decision["owner_selection"]["state_path"],
                    package_dir=decision["package_dir"],
                    selection={"generation": decision["approval"]["subject"]["generation"], "approval_id": aid},
                    installation=decision["installation"], **refs)

    def verify_selector(self, journal, phase):
        expected = self.selector(journal["decision"], phase)
        need(protected(self.current) == canonical(expected), "canonical current selector differs")
        for key in ("approval","provenance_config","controller_config"):
            need(parse(bound(expected[key])) == journal["decision"][key], "selected configuration changed")
        return expected

    def prepare(self, path, expected_sha):
        with self.locked():
            raw = protected(path)
            need(digest(raw) == hexid(expected_sha), "independently selected decision bytes differ")
            decision = parse(raw)
            aid = self.validate(decision)
            journal = self.journal()
            claim = self.root / (aid + ".decision.json")
            if journal and journal["phase"] == "pending":
                need(journal["decision_sha256"] == expected_sha and journal["decision"] == decision,
                     "another pending approval owns the authority")
            else:
                need(journal is None or journal["phase"] == "invalidated", "invalidate prior selection first")
                need(not os.path.lexists(self.current) and not os.path.lexists(claim)
                     and not os.path.lexists(self.root / (aid + ".retired.json"))
                     and (journal is None or journal["decision"]["approval_id"] != aid),
                     "historical approval cannot be republished")
                journal = dict(schema=1, phase="pending", decision_sha256=expected_sha,
                               decision=decision, receipt=None)
                # Persist intent before creating any selectable file.
                self.save(journal, "pending")
            self.write(claim, raw, mode=0o600, immutable=True)
            selector = self.selector(decision, "pending")
            self.write(Path(selector["approval"]["path"]), canonical(decision["approval"]), immutable=True)
            if os.path.lexists(self.current):
                need(protected(self.current) == canonical(selector), "existing pending selector differs")
            self.write(self.current, canonical(selector))
            self.verify_selector(journal, "pending")
            return selector

    def compatible_identity(self, decision):
        # The pinned Image-build configuration constructs BoxControl and its
        # Unix transport in-process. Distinct owner/peer is not supported by
        # this installed path; report HOLD, never choose a replacement ID.
        owner = decision["owner_selection"]
        uid, gid = pair(owner["project_owner"])
        need(owner["controller_peer"] == [uid, gid],
             "selected distinct owner/peer requires reviewed separate-peer adapter")
        account = pwd.getpwuid(uid)
        project = Path(owner["project_path"])
        home = Path(account.pw_dir).resolve()
        need(project.is_absolute() and project.resolve() == project
             and (project == home or project.is_relative_to(home)),
             "selected nonroot Project outside actual home requires reviewed Project admission")
        # Host-install verifier separately checks actual NSS/primary group,
        # selected mode access, supplementary groups, mounts and socket peer.

    def client_gate(self, journal):
        # Read actual selected installed client under the selected account.
        # No mutation, test gate override, or source-tree import.
        program = ("import json; from zog.box_control import shared_builds; "
                   "print(json.dumps({'client_complete': shared_builds.CLIENT_COMPLETE is True}))")
        result = self.child(journal, ["-c", program], capture=True)
        need(parse(result.stdout) == {"client_complete": True},
             "reviewed installed Box-control client capability is disabled")

    def verify_installation(self, journal):
        """Invoke Host-install's real verifier, not a new executable or PASS."""
        decision = journal["decision"]
        claim = self.root / (decision["approval_id"] + ".decision.json")
        need(digest(protected(claim)) == journal["decision_sha256"], "owner decision changed")
        verifier = decision["verifier"]
        bound(verifier["interpreter"], 256*1024*1024)
        bound(verifier["module"], 64*1024*1024)
        # The independently reviewed observer environment must already be
        # installed and protected. Never execute the candidate to attest itself.
        executable = [verifier["interpreter"]["path"], "-I", "-B"]
        spec = subprocess.run([*executable, "-c",
            "import importlib.util; print(importlib.util.find_spec('zog.host_install.compiler_installation_evidence').origin)"],
            check=True, capture_output=True, env=ENV, cwd="/", timeout=30, pass_fds=(self.lease,))
        need(spec.stdout.decode().strip() == verifier["module"]["path"],
             "installed observer module origin differs")
        descriptor = self.root / (decision["approval_id"] + ".descriptor.json")
        raw = canonical(decision["installation"])
        self.write(descriptor, raw, immutable=True)
        ref = decision["installation_selection"]
        result = subprocess.run([*executable, "-m", VERIFIER_MODULE,
            "--selection", ref["path"], "--expected-selection-sha256", ref["sha256"],
            "verify", "--descriptor", str(descriptor), "--expected-descriptor-sha256", digest(raw)],
            check=True, capture_output=True, env=ENV, cwd="/", timeout=900, pass_fds=(self.lease,))
        # Exact actual PR76 response: transport-only is actual read-only
        # SO_PEERCRED ping, never evidence of an execution grant.
        need(parse(result.stdout) == dict(status="current-installation-observation",
            service="active-manager-observed", authenticated_controller_peer="transport-only",
            execution_authorized=False, grant_authorized=False, native_compiler_accepted=False),
            "actual active installation/transport verification refused")
    def freshness(self, journal, selector, operation):
        self.compatible_identity(journal["decision"])
        self.verify_installation(journal)
        self.client_gate(journal)
        self.verify_selector(journal, selector["phase"])

    @contextmanager
    def no_old_grants(self, decision):
        """Fence promotion against active grant paths, including unused grants.

        Root-control owner first reconciles retained work and archives old
        grants under its existing protected administrator procedure. We do
        not delete, revoke or derive grants from the adoption receipt.
        """
        fd = directory(GRANTS)
        try:
            st = os.fstat(fd)
            need(st.st_gid == 0 and stat.S_IMODE(st.st_mode) == 0o700,
                 "unprotected controller approval directory")
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError as exc:
                raise AuthorityError("controller approval directory busy") from exc
            prefix = digest(decision["owner_selection"]["project_path"].encode()) + "-"
            need(not any(name.startswith(prefix) for name in os.listdir(fd)),
                 "obsolete or unused controller grant still active")
            need((st.st_dev,st.st_ino) == (GRANTS.stat().st_dev,GRANTS.stat().st_ino),
                 "controller approval directory replaced")
            yield
        finally:
            os.close(fd)

    def child(self, journal, args, *, capture=False):
        decision = journal["decision"]
        uid, gid = pair(decision["owner_selection"]["project_owner"])
        bound(decision["interpreter"], 256*1024*1024)
        return subprocess.run([decision["interpreter"]["path"], "-I", "-B", *args],
                              user=uid, group=gid, extra_groups=[], env=ENV, cwd="/",
                              check=True, capture_output=capture, pass_fds=(self.lease,))

    def producer(self, journal, selector, args, *, capture=False, extend_compiler=False):
        need(type(extend_compiler) is bool, "explicit compiler extension policy required")
        return self.child(journal, ["-m", "zog.image_build",
                    "--package-dir", selector["package_dir"], "--state-dir", selector["state_path"],
                    "--provenance-config", selector["provenance_config"]["path"],
                    "--controller-config", selector["controller_config"]["path"],
                    "--protected-adoption-selection", str(self.current),
                    "--integrity-policy", "development", "--compilation-environment", "shared",
                    *(["--extend-compiler"] if extend_compiler else []), *args],
                    capture=capture)

    def receipt(self, journal, selector):
        # Exact pinned producer readback under the actual Project owner, not
        # root traversal of mutable Project paths. No approval derived from it.
        program = ("import json,sys; from pathlib import Path; "
                   "from zog.image_build.portable_adoption import _receipt_chain; "
                   "print(json.dumps(_receipt_chain(Path(sys.argv[1]))[-1]))")
        op = Path(selector["state_path"]) / "image-build/imports" / selector["selection"]["generation"]
        actual = parse(self.child(journal, ["-c", program, str(op)], capture=True).stdout)
        expected = dict(schema=1, kind="portable-generation-adoption-receipt-v1",
                        approval=journal["decision"]["approval"], approval_id=selector["selection"]["approval_id"],
                        purpose="ordinary-compiler-input", status="accepted-custody-for-compiler-review")
        need(actual == expected, "receipt missing, conflicting or superseded")
        return expected

    def reobserve_existing_reapproval(self, journal, selector, expected_sha):
        """Read only: use the installed producer's custody verifier without
        entering its protected-selector CLI or publishing another receipt.

        The root authority has already authenticated the exact selector and
        installation. The child runs as the selected Project owner; it cannot
        confer authority or execute a compiler operation. A search-only
        protected ancestor need not be opened for directory enumeration.
        """
        # The chain tip and exact externally observed receipt are checked
        # before reobserving any Project-owned subject. Read the independently
        # bound provenance bytes using the existing descriptor's digest.
        program = """
import hashlib, json, sys
from pathlib import Path
from zog.image_build import ImageBuild
from zog.image_build.metadata import identity
from zog.image_build.portable_adoption import _receipt_chain, _reobserve
from zog.image_build.portable_generation import _read, _json, MAX_ENVELOPE
from zog.image_build.provenance import Provenance

state, package, generation, aid, expected, config, config_sha = sys.argv[1:]
state = Path(state)
raw = _read(Path(config), MAX_ENVELOPE)
if hashlib.sha256(raw).hexdigest() != config_sha:
    raise RuntimeError("selected provenance configuration changed")
builder = ImageBuild(package_dir=package, state_dir=state,
                     provenance=Provenance.from_configuration(state, _json(raw)),
                     integrity_policy="development")
with builder.locked():
    receipt = _receipt_chain(state / "image-build/imports" / generation)[-1]
    if receipt["approval_id"] != aid or identity(receipt) != expected:
        raise RuntimeError("existing reapproval receipt missing, conflicting or superseded")
    _reobserve(builder, generation, receipt["approval"], aid, recheck_evidence=True)
    print(json.dumps(receipt))
"""
        actual = parse(self.child(journal, ["-c", program, selector["state_path"],
            selector["package_dir"], selector["selection"]["generation"],
            selector["selection"]["approval_id"], expected_sha,
            selector["provenance_config"]["path"], selector["provenance_config"]["sha256"]],
            capture=True).stdout)
        # Compare with the independent protected decision, not merely an ID
        # appearing in a Project-owned file or the caller's supplied digest.
        receipt = self.receipt(journal, selector)
        need(actual == receipt and identity(receipt) == expected_sha,
             "existing reapproval receipt readback differs")
        return receipt

    def complete(self, *, expected_existing_reapproval_receipt_sha256=None):
        with self.locked():
            journal = self.journal()
            need(journal and journal["phase"] in ("pending","promoting"), "no pending adoption")
            existing = expected_existing_reapproval_receipt_sha256
            if existing is not None:
                existing = hexid(existing)
                need(journal["decision"]["approval"]["kind"] ==
                     "portable-generation-adoption-reapproval-v1",
                     "existing receipt completion requires a pending reapproval")
                need(journal["receipt"] is None or journal["receipt"] == existing,
                     "existing reapproval receipt conflicts with promotion intent")
            if journal["phase"] == "promoting":
                # A lost current publication is reconciled only for the
                # same protected decision, never from a historical selector.
                pending = self.selector(journal["decision"], "pending")
                current = self.selector(journal["decision"], "current")
                need(protected(self.current) in (canonical(pending),canonical(current)),
                     "interrupted selector publication differs")
                self.write(self.current, canonical(pending))
            pending = self.verify_selector(journal, "pending")
            self.freshness(journal, pending, "adopt")
            decision = journal["decision"]
            # Old work must be settled by the independent controller owner
            # before reapproval, not merely before the final selector write.
            with self.no_old_grants(decision):
                pass
            if existing is not None:
                # Explicit administrative recovery of an independently
                # observed successful producer operation. Never fall back to
                # rerunning the producer if its receipt is absent or stale.
                receipt = self.reobserve_existing_reapproval(journal, pending, existing)
            else:
                operation = ("generation-reapprove" if decision["approval"]["kind"] ==
                             "portable-generation-adoption-reapproval-v1" else "generation-adopt")
                output = self.producer(journal, pending, [operation, pending["selection"]["generation"],
                    "--approval", pending["approval"]["path"], "--expected-approval-id",
                    pending["selection"]["approval_id"]], capture=True)
                receipt = self.receipt(journal, pending)
                need(parse(output.stdout) == receipt, "adoption receipt readback differs")
            need(journal["receipt"] is None or journal["receipt"] == identity(receipt),
                 "adoption receipt readback differs")
            self.freshness(journal, pending, "promote")
            with self.no_old_grants(decision):
                if existing is not None:
                    need(self.receipt(journal, pending) == receipt,
                         "existing reapproval receipt changed before promotion")
                journal = self.save(journal, "promoting", identity(receipt))
                current = dict(pending, phase="current")
                self.write(self.current, canonical(current))
                self.verify_selector(journal, "current")
                self.save(journal, "current", identity(receipt))
                return current

    def _invalidate_locked(self):
        journal = self.journal()
        if journal is None:
            if os.path.lexists(self.current_installation):
                protected(self.current_installation)
                self.current_installation.unlink()
                self.sync()
            return
        journal = self.save(journal, "invalidating", journal["receipt"])
        if os.path.lexists(self.current):
            protected(self.current)
            self.current.unlink()
        if os.path.lexists(self.current_installation):
            protected(self.current_installation)
            self.current_installation.unlink()
        self.sync()
        # Retire even an intent interrupted before its immutable claim.
        aid = hexid(journal["decision"]["approval_id"])
        self.write(self.root / (aid + ".retired.json"), canonical(dict(
            approval_id=aid, decision_sha256=journal["decision_sha256"])), mode=0o600, immutable=True)
        self.save(journal, "invalidated", journal["receipt"])

    @contextmanager
    def mutation_fence(self):
        """Installer integration port, not authorization to mutate.

        Caller must separately prove writer exclusion and reconcile/retire
        protected opening grants/jobs before changing installed service bytes.
        Hold the same lease throughout that independently authorized operation.
        """
        with self.locked():
            self._invalidate_locked()
            yield

    def invalidate(self):
        with self.mutation_fence():
            pass

    @contextmanager
    def admission(self, operation):
        need(operation in ("plan-shared","build","resume","opening"), "unsupported adopted admission")
        with self.locked():
            journal = self.journal()
            need(journal and journal["phase"] == "current", "no current authority")
            selector = self.verify_selector(journal, "current")
            self.freshness(journal, selector, operation)
            need(identity(self.receipt(journal, selector)) == journal["receipt"], "current receipt differs")
            yield journal, selector
            self.verify_selector(journal, "current")

    def check_plan(self, journal, selector, raw):
        plan = parse(raw)
        fields(plan, "schema nonce compiler_lineage opening" +
               (" extend_compiler" if isinstance(plan, dict) and "extend_compiler" in plan else ""))
        need("extend_compiler" not in plan or plan["extend_compiler"] is True,
             "opening compiler extension policy must be explicit true or omitted")
        lineage = plan["compiler_lineage"]
        subject = journal["decision"]["approval"]["subject"]
        need(isinstance(lineage, dict), "opening adoption lineage differs")
        baseline_mode = subject.get("mode") == "filesystem-only"
        if baseline_mode:
            # Image-build PR56: imported content is an approved Build Record
            # material, never an invented historical canonical record root.
            fields(lineage, "schema adopted_generation approval_id adoption_receipt baseline_id manifest_sha256 local_roots")
            baseline = subject.get("baseline")
            need(isinstance(baseline, dict), "opening baseline subject differs")
            fields(baseline, "schema kind source_generation source_scope manifest_sha256 "
                   "root_transfer_id historical_production manifest_identity inherited_packages")
            members = baseline["inherited_packages"]
            need(lineage["schema"] == 2 and subject.get("baseline_id") == hexid(lineage["baseline_id"])
                 and identity(baseline) == lineage["baseline_id"]
                 and baseline["schema"] == 1
                 and baseline["kind"] == "owner-trusted-compiler-baseline"
                 and baseline["historical_production"] == "unverified"
                 and baseline["source_generation"] == subject["generation"]
                 and baseline["source_scope"] == subject["source_scope"]
                 and baseline["manifest_sha256"] == subject["manifest_sha256"]
                 and baseline["root_transfer_id"] == subject["transfer_id"]
                 and isinstance(members, list) and bool(members)
                 and all(isinstance(name, str) and name for name in members)
                 and len(set(members)) == len(members)
                 and isinstance(lineage["local_roots"], list)
                 and all(isinstance(key, str) and re.fullmatch("sha256:[0-9a-f]{64}", key)
                         for key in lineage["local_roots"])
                 and len(set(lineage["local_roots"])) == len(lineage["local_roots"])
                 and plan.get("extend_compiler") is True,
                 "opening baseline subject or extension differs")
            hexid(baseline["manifest_identity"])
        else:
            # Preserve the exact PR72 schema-1 historical and strict contract.
            fields(lineage, "schema adopted_generation approval_id adoption_receipt provenance_root manifest_sha256 local_roots")
            need(lineage["schema"] == 1
                 and lineage["provenance_root"] == subject["provenance_root"],
                 "opening adoption lineage differs")
        need(plan["schema"] == 1
             and re.fullmatch("[0-9a-f]{32}", plan["nonce"])
             and lineage["adopted_generation"] == selector["selection"]["generation"]
             and lineage["approval_id"] == selector["selection"]["approval_id"]
             and lineage["adoption_receipt"] == journal["receipt"]
             and lineage["manifest_sha256"] == subject["manifest_sha256"],
             "opening adoption lineage differs")
        opening = plan["opening"]
        fields(opening, "operation contract pipeline_id attempt_id root_id compiler_generation compiler_root compiler_manifest_identity integrity_policy package_order")
        compiler = hexid(opening["compiler_generation"])
        need(opening["operation"] == "open" and opening["contract"] == "zog-shared-compilation-v1"
             and opening["integrity_policy"] == "development"
             and opening["compiler_root"] == str(Path(selector["state_path"]) / "image-build/generations" / compiler / "root")
             and isinstance(opening["package_order"], list) and opening["package_order"]
             and all(isinstance(k,str) and k for k in opening["package_order"])
             and len(set(opening["package_order"])) == len(opening["package_order"]),
             "opening selection differs")
        seed = dict(nonce=plan["nonce"], lineage=lineage, compiler=compiler,
                    manifest=hexid(opening["compiler_manifest_identity"]), policy="development",
                    packages=opening["package_order"])
        if plan.get("extend_compiler") is True:
            seed["extend_compiler"] = True
        pipeline = identity(dict(seed, purpose="pipeline"))[:32]
        attempt = "image-" + identity(dict(seed, purpose="attempt"))[:32]
        need(opening["pipeline_id"] == pipeline and opening["attempt_id"] == attempt
             and opening["root_id"] == identity(dict(pipeline=pipeline, attempt=attempt,
                                        contract=opening["contract"]))[:32], "opening identity differs")
        return plan

    def publish_plan(self, path, expected_sha):
        """Only retains independently selected producer metadata, never a grant."""
        with self.admission("opening") as (journal, selector):
            raw = protected(path)
            need(digest(raw) == hexid(expected_sha), "independently selected plan bytes differ")
            self.check_plan(journal, selector, raw)
            target = self.root / (expected_sha + ".plan.json")
            self.write(target, raw, immutable=True)
            return str(target)

    @contextmanager
    def opening_admission(self, plan_sha256):
        """Port for a separately reviewed grant publisher, under the same lease.

        Does not validate or publish the privileged grant itself. That owner
        must independently reobserve compiler selection, backing, and peer.
        """
        with self.admission("opening") as (journal, selector):
            expected = hexid(plan_sha256)
            raw = protected(self.root / (expected + ".plan.json"))
            need(digest(raw) == expected, "protected plan differs")
            plan = self.check_plan(journal, selector, raw)
            yield plan["opening"]

    def run(self, operation, generation_or_pipeline, targets=(), plan=None, plan_sha256=None, *,
            extend_compiler=False):
        need(type(extend_compiler) is bool, "explicit compiler extension policy required")
        with self.admission(operation) as (journal, selector):
            if operation == "resume":
                need(re.fullmatch("[0-9a-f]{32}", generation_or_pipeline) and not targets and plan is None and plan_sha256 is None,
                     "invalid resume identity")
                args = ["resume", generation_or_pipeline]
            else:
                need(operation in ("plan-shared","build") and targets
                     and all(re.fullmatch("[A-Za-z0-9][A-Za-z0-9_.+-]*", t) for t in targets),
                     "invalid targets")
                generation = hexid(generation_or_pipeline)
                args = [operation, str(Path(selector["state_path"]) / "image-build/generations" / generation), *targets]
                if operation == "build":
                    need(plan is not None and plan_sha256 is not None, "independently selected plan required")
                    p = Path(plan)
                    need(p == self.root / (hexid(plan_sha256) + ".plan.json"), "noncanonical plan selection")
                    raw = protected(p)
                    need(digest(raw) == plan_sha256, "protected opening plan differs")
                    selected_plan = self.check_plan(journal, selector, raw)
                    need(selected_plan["opening"]["compiler_generation"] == generation, "planned compiler differs")
                    need(selected_plan.get("extend_compiler", False) is extend_compiler,
                         "approved compiler extension policy differs")
                    args += ["--shared-open-plan", str(p)]
                else:
                    need(plan is None and plan_sha256 is None, "unexpected opening plan")
            # PR50 resume compares the explicit invocation policy and exact
            # retained adopted envelope/derived IDs before any continuation.
            return self.producer(journal, selector, args, extend_compiler=extend_compiler)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    subs = parser.add_subparsers(dest="operation", required=True)
    prepare = subs.add_parser("prepare")
    prepare.add_argument("decision", type=Path)
    prepare.add_argument("--expected-decision-sha256", required=True)
    select = subs.add_parser("select-installation")
    select.add_argument("selection", type=Path)
    select.add_argument("--expected-selection-sha256", required=True)
    complete = subs.add_parser("complete")
    complete.add_argument("--expected-existing-reapproval-receipt-sha256",
                          help="canonical digest of the independently observed, already-produced reapproval receipt")
    subs.add_parser("invalidate")
    publish = subs.add_parser("publish-plan")
    publish.add_argument("plan", type=Path)
    publish.add_argument("--expected-plan-sha256", required=True)
    for name in ("plan-shared","build"):
        p = subs.add_parser(name)
        p.add_argument("identity")
        p.add_argument("targets", nargs="+")
        p.add_argument("--extend-compiler", action="store_true")
        if name == "build":
            p.add_argument("--plan", required=True, type=Path)
            p.add_argument("--expected-plan-sha256", required=True)
    p = subs.add_parser("resume")
    p.add_argument("identity")
    p.add_argument("--extend-compiler", action="store_true")
    args = parser.parse_args()
    authority = Authority()
    if args.operation == "prepare":
        print(json.dumps(authority.prepare(args.decision, args.expected_decision_sha256), indent=2))
    elif args.operation == "select-installation":
        print(json.dumps(authority.select_installation(args.selection, args.expected_selection_sha256), indent=2))
    elif args.operation == "complete":
        print(json.dumps(authority.complete(
            expected_existing_reapproval_receipt_sha256=args.expected_existing_reapproval_receipt_sha256),
            indent=2))
    elif args.operation == "invalidate":
        authority.invalidate()
    elif args.operation == "publish-plan":
        print(authority.publish_plan(args.plan, args.expected_plan_sha256))
    else:
        authority.run(args.operation, args.identity, getattr(args,"targets",()),
                      getattr(args,"plan",None), getattr(args,"expected_plan_sha256",None),
                      extend_compiler=getattr(args,"extend_compiler",False))


if __name__ == "__main__":
    main()
