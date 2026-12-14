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
VERIFIER = Path("/usr/libexec/zog/compiler-installation-verify-current")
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

    def validate(self, decision):
        fields(decision, "schema kind source_scope transfer_id destination_scope owner_selection "
               "generation approval_id approval provenance_config controller_config installation "
               "installation_selection_sha256 package_dir interpreter verifier_sha256 fence_reference")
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
        summary = parse(bound({"path": desc["evidence_path"], "sha256": desc["evidence_sha256"]}, 1024*1024))
        need(summary["kind"] == "zog-compiler-destination-installation-evidence-v1"
             and summary["schema"] == 1 and summary["installation_id"] == desc["identity"]
             and [summary["host_id"], summary["project_id"]] == decision["destination_scope"]
             and summary["selection_sha256"] == hexid(decision["installation_selection_sha256"])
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
        hexid(decision["verifier_sha256"])
        need(isinstance(decision["fence_reference"], str) and decision["fence_reference"].strip(),
             "independent writer fence required")
        return aid

    def selector(self, decision, phase):
        aid = self.validate(decision)
        refs = {}
        for key in ("approval","provenance_config","controller_config"):
            path = self.root / (aid + "." + key + ".json")
            raw = canonical(decision[key])
            refs[key] = {"path": str(path), "sha256": digest(raw)}
        return dict(schema=1, kind=KIND, phase=phase, boot_id=boot(),
                    state_path=decision["owner_selection"]["state_path"],
                    package_dir=decision["package_dir"],
                    selection={"generation": decision["approval"]["subject"]["generation"], "approval_id": aid},
                    installation=decision["installation"], **refs)

    def verify_selector(self, journal, phase):
        expected = self.selector(journal["decision"], phase)
        need(protected(self.current) == canonical(expected), "canonical current selector differs")
        for key in ("approval","provenance_config","controller_config"):
            need(bound(expected[key]) == canonical(journal["decision"][key]), "selected configuration changed")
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
            for key in ("approval","provenance_config","controller_config"):
                self.write(Path(selector[key]["path"]), canonical(decision[key]), immutable=True)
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

    def freshness(self, journal, selector, operation):
        # Deliberately fixed integration interface. No caller-provided PASS,
        # command, path override, environment selector or fixture gate.
        decision = journal["decision"]
        self.compatible_identity(decision)
        need(digest(protected(VERIFIER, 64*1024*1024)) == decision["verifier_sha256"],
             "selected installed freshness verifier unavailable or differs")
        claim = self.root / (decision["approval_id"] + ".decision.json")
        need(digest(protected(claim)) == journal["decision_sha256"], "owner decision changed")
        result = subprocess.run([str(VERIFIER), "--decision", str(claim),
                                 "--expected-decision-sha256", journal["decision_sha256"],
                                 "--selector", str(self.current), "--operation", operation],
                                check=True, capture_output=True, env=ENV, cwd="/", timeout=120,
                                pass_fds=(self.lease,))
        expected = dict(schema=1, kind="zog-compiler-installation-current-v1",
                        decision_sha256=journal["decision_sha256"], selector_sha256=identity(selector),
                        approval_id=decision["approval_id"], installation_id=decision["installation"]["identity"],
                        boot_id=boot(), operation=operation, fence_reference=decision["fence_reference"],
                        result="verified-current")
        need(parse(result.stdout) == expected, "actual installation/fence verification refused")
        self.client_gate(journal)
        self.verify_selector(journal, selector["phase"])

    def child(self, journal, args, *, capture=False):
        decision = journal["decision"]
        uid, gid = pair(decision["owner_selection"]["project_owner"])
        bound(decision["interpreter"], 256*1024*1024)
        return subprocess.run([decision["interpreter"]["path"], "-I", "-B", *args],
                              user=uid, group=gid, extra_groups=[], env=ENV, cwd="/",
                              check=True, capture_output=capture, pass_fds=(self.lease,))

    def producer(self, journal, selector, args, *, capture=False):
        return self.child(journal, ["-m", "zog.image_build",
                    "--package-dir", selector["package_dir"], "--state-dir", selector["state_path"],
                    "--provenance-config", selector["provenance_config"]["path"],
                    "--controller-config", selector["controller_config"]["path"],
                    "--protected-adoption-selection", str(self.current),
                    "--integrity-policy", "development", "--compilation-environment", "shared", *args],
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

    def complete(self):
        with self.locked():
            journal = self.journal()
            need(journal and journal["phase"] in ("pending","promoting"), "no pending adoption")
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
            operation = ("generation-reapprove" if decision["approval"]["kind"] ==
                         "portable-generation-adoption-reapproval-v1" else "generation-adopt")
            output = self.producer(journal, pending, [operation, pending["selection"]["generation"],
                "--approval", pending["approval"]["path"], "--expected-approval-id",
                pending["selection"]["approval_id"]], capture=True)
            receipt = self.receipt(journal, pending)
            need(parse(output.stdout) == receipt and
                 (journal["receipt"] is None or journal["receipt"] == identity(receipt)),
                 "adoption receipt readback differs")
            self.freshness(journal, pending, "promote")
            journal = self.save(journal, "promoting", identity(receipt))
            current = dict(pending, phase="current")
            self.write(self.current, canonical(current))
            self.verify_selector(journal, "current")
            self.save(journal, "current", identity(receipt))
            return current

    def _invalidate_locked(self):
        journal = self.journal()
        if journal is None:
            return
        journal = self.save(journal, "invalidating", journal["receipt"])
        if os.path.lexists(self.current):
            protected(self.current)
            self.current.unlink()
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
        fields(plan, "schema nonce compiler_lineage opening")
        lineage = plan["compiler_lineage"]
        subject = journal["decision"]["approval"]["subject"]
        fields(lineage, "schema adopted_generation approval_id adoption_receipt provenance_root manifest_sha256 local_roots")
        need(plan["schema"] == lineage["schema"] == 1
             and re.fullmatch("[0-9a-f]{32}", plan["nonce"])
             and lineage["adopted_generation"] == selector["selection"]["generation"]
             and lineage["approval_id"] == selector["selection"]["approval_id"]
             and lineage["adoption_receipt"] == journal["receipt"]
             and lineage["provenance_root"] == subject["provenance_root"]
             and lineage["manifest_sha256"] == subject["manifest_sha256"], "opening adoption lineage differs")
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

    def run(self, operation, generation_or_pipeline, targets=(), plan=None, plan_sha256=None):
        with self.admission(operation) as (journal, selector):
            if operation == "resume":
                need(re.fullmatch("[0-9a-f]{32}", generation_or_pipeline) and not targets and plan is None,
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
                    args += ["--shared-open-plan", str(p)]
                else:
                    need(plan is None and plan_sha256 is None, "unexpected opening plan")
            return self.producer(journal, selector, args)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    subs = parser.add_subparsers(dest="operation", required=True)
    prepare = subs.add_parser("prepare")
    prepare.add_argument("decision", type=Path)
    prepare.add_argument("--expected-decision-sha256", required=True)
    subs.add_parser("complete")
    subs.add_parser("invalidate")
    publish = subs.add_parser("publish-plan")
    publish.add_argument("plan", type=Path)
    publish.add_argument("--expected-plan-sha256", required=True)
    for name in ("plan-shared","build"):
        p = subs.add_parser(name)
        p.add_argument("identity")
        p.add_argument("targets", nargs="+")
        if name == "build":
            p.add_argument("--plan", required=True, type=Path)
            p.add_argument("--expected-plan-sha256", required=True)
    p = subs.add_parser("resume")
    p.add_argument("identity")
    args = parser.parse_args()
    authority = Authority()
    if args.operation == "prepare":
        print(json.dumps(authority.prepare(args.decision, args.expected_decision_sha256), indent=2))
    elif args.operation == "complete":
        print(json.dumps(authority.complete(), indent=2))
    elif args.operation == "invalidate":
        authority.invalidate()
    elif args.operation == "publish-plan":
        print(authority.publish_plan(args.plan, args.expected_plan_sha256))
    else:
        authority.run(args.operation, args.identity, getattr(args,"targets",()),
                      getattr(args,"plan",None), getattr(args,"expected_plan_sha256",None))


if __name__ == "__main__":
    main()
