"""Persistent SQS consumer for the GitHub-to-EC2 execution gateway."""

import argparse
import json
import os
from datetime import datetime, timedelta, timezone
from pathlib import Path

from ..workspace import save as atomic_save

from .ledger import (
    LedgerConflict,
    accept,
    active_request_ids,
    claim_handoff,
    dispatcher_lock,
    load_dispatch,
    load_request,
    reconcile_all,
    reconcile_dispatch,
    reconcile_request,
    record_acknowledgement,
    record_failure,
    release_handoff,
    summary as ledger_summary,
)
from .adoption import (
    adopt_workspace,
    load_adoption,
    load_request as load_adoption_request,
    recover_rejected_adoption,
)
from .image_build_dispatch import prepare_image_build_dispatch
from .image_build_execution import observe_submitted, submit_prepared
from .task_catalogue import load as load_task_catalogue
from .generic_pipeline import advance as advance_generic, status as generic_status
from .generic_reporting import progress as generic_progress
from .protocol import RequestProtocolError, loads_request
from .historical import inspect as inspect_historical, retire as retire_historical
from .queues import (
    AWS_REGION,
    DEAD_LETTER_QUEUE_NAME,
    PRIMARY_QUEUE_NAME,
    canonical_queue_target,
    queue_status,
    verify_queue_configuration,
)


DEFAULT_STATE_DIRECTORY = "/var/lib/host-deploy-gateway"
VISIBILITY_TIMEOUT_SECONDS = 60
LONG_POLL_SECONDS = 20
REVIEWED_MINIMUM_ADVANCE_SECONDS = 15
REVIEWED_ADVANCE_MARKER = "reviewed-generic-advance.json"


def _reviewed_clock():
    return datetime.now(timezone.utc)


def _reserve_reviewed_advance(root, request_id, catalogue_identity):
    """Durably bound one globally rate-limited supervisor action before work.

    Called only while holding dispatcher_lock: per-poll SQS volume cannot
    accelerate SSM mutation. A lost/restarted action retains its marker.
    """
    root = Path(root)
    path = root / REVIEWED_ADVANCE_MARKER
    now = _reviewed_clock().astimezone(timezone.utc)
    if path.is_symlink():
        raise RuntimeError("reviewed supervisor marker is a symlink")
    if path.exists():
        if not path.is_file() or path.stat().st_size > 4096:
            raise RuntimeError("reviewed supervisor marker is unsafe")
        try:
            marker = json.loads(path.read_text())
            when = datetime.fromisoformat(marker["reserved_at"])
            if (type(marker) is not dict or set(marker) != {
                    "schema", "reserved_at", "request_id", "catalogue_sha256"}
                    or marker["schema"] != 1 or when.tzinfo is None
                    or type(marker["request_id"]) is not str
                    or len(marker["request_id"]) != 32
                    or type(marker["catalogue_sha256"]) is not str
                    or not marker["catalogue_sha256"].startswith("sha256:")):
                raise ValueError("invalid marker")
            when = when.astimezone(timezone.utc)
        except (OSError, ValueError, KeyError, TypeError):
            raise RuntimeError("reviewed supervisor marker is corrupted") from None
        if when > now + timedelta(seconds=5):
            raise RuntimeError("reviewed supervisor clock moved backwards")
        if now - when < timedelta(seconds=REVIEWED_MINIMUM_ADVANCE_SECONDS):
            return False
    atomic_save(path, {
        "schema": 1,
        "reserved_at": now.isoformat(),
        "request_id": request_id,
        "catalogue_sha256": catalogue_identity,
    })
    return True


def _receive_count(message):
    attributes = message.get("Attributes")
    if not isinstance(attributes, dict):
        return 1
    raw = attributes.get("ApproximateReceiveCount", "1")
    try:
        count = int(raw)
    except (TypeError, ValueError):
        return 1
    return max(1, min(count, 1_000_000))


class GatewayConsumer:
    def __init__(self, state_directory, primary_target, dead_letter_target, *,
                 client, approved_generic_catalogue=None,
                 approved_catalogue_identity=None, approved_catalogue_path=None):
        self.state_directory = Path(state_directory)
        self.client = client
        self.configuration = verify_queue_configuration(
            client, primary_target, dead_letter_target
        )
        if ((approved_generic_catalogue is None)
                != (approved_catalogue_identity is None)):
            raise ValueError("reviewed generic catalogue must have exact digest")
        self.approved_generic_catalogue = approved_generic_catalogue
        self.approved_catalogue_identity = approved_catalogue_identity
        self.approved_catalogue_path = approved_catalogue_path

    def _advance_one_reviewed(self):
        """At most one stage across durable admitted requests per iteration.

        Operator-enabled only; status-only and external-observed-state jobs
        continue using their separate explicit administrative commands.
        """
        if self.approved_generic_catalogue is None:
            return None
        if getattr(self, "approved_catalogue_path", None):
            current, identity = load_task_catalogue(
                self.approved_catalogue_path, require_root_owned=True
            )
            if (identity != self.approved_catalogue_identity
                    or current != self.approved_generic_catalogue):
                raise RuntimeError(
                    "reviewed generic catalogue changed: supervisor authorization revoked"
                )
        for request_id in active_request_ids(self.state_directory, strict=True):
            state = load_request(self.state_directory, request_id)
            if (state["request"]["operation"] != "build.submit"
                    or state["states"]["admission"] != "admitted"):
                continue
            dispatch = load_dispatch(self.state_directory, request_id)
            if dispatch is None:
                if not _reserve_reviewed_advance(
                        self.state_directory, request_id,
                        self.approved_catalogue_identity):
                    return None
                prepare_image_build_dispatch(
                    self.state_directory, request_id,
                    task_catalogue=self.approved_generic_catalogue,
                    task_catalogue_identity=self.approved_catalogue_identity,
                )
                return {"request_id": request_id, "action": "prepared"}
            if dispatch["phase"] != "prepared":
                continue
            # A retained dispatch is immutable, but automatic permission to
            # advance it is revocable: replacement of the protected task
            # catalogue must not continue an old job in the background.
            approved = dispatch.get("binding")
            if (type(approved) is not dict
                    or approved.get("task_catalogue_identity")
                    != self.approved_catalogue_identity):
                raise RuntimeError(
                    "reviewed generic catalogue changed since dispatch preparation; "
                    "manual owner reconciliation required"
                )
            current = generic_status(self.state_directory, request_id)
            if current["phase"] in ("uncertain", "failed", "completed"):
                continue
            if not _reserve_reviewed_advance(
                    self.state_directory, request_id,
                    self.approved_catalogue_identity):
                return None
            advance_generic(self.state_directory, request_id)
            return {"request_id": request_id, "action": "advanced"}
        return None

    @property
    def primary_url(self):
        return self.configuration["primary_url"]

    def _failure(self, message, error):
        record_failure(
            self.state_directory,
            message_id=message.get("MessageId", "unknown"),
            receive_count=_receive_count(message),
            body=message.get("Body", ""),
            error=error,
        )

    def handle_message(self, message):
        message_id = message.get("MessageId")
        receipt = message.get("ReceiptHandle")
        body = message.get("Body")
        receive_count = _receive_count(message)
        if not isinstance(message_id, str) or not message_id:
            error = ValueError("SQS message has no MessageId")
            self._failure(message, error)
            return {"accepted": False, "error": str(error)}
        if not isinstance(receipt, str) or not receipt:
            error = ValueError("SQS message has no ReceiptHandle")
            self._failure(message, error)
            return {"accepted": False, "error": str(error)}
        if not isinstance(body, str):
            error = ValueError("SQS message body is not text")
            self._failure(message, error)
            return {"accepted": False, "error": str(error)}

        try:
            request = loads_request(body)
            state, duplicate = accept(
                self.state_directory,
                request,
                message_id=message_id,
                receive_count=receive_count,
            )
        except (RequestProtocolError, LedgerConflict, ValueError) as error:
            self._failure(message, error)
            return {"accepted": False, "error": str(error)}

        record_acknowledgement(
            self.state_directory,
            request["request_id"],
            "delete_attempting",
        )
        try:
            self.client.delete_message(
                QueueUrl=self.primary_url,
                ReceiptHandle=receipt,
            )
        except Exception as error:
            record_acknowledgement(
                self.state_directory,
                request["request_id"],
                "delete_uncertain",
                error=error,
            )
            return {
                "accepted": True,
                "duplicate": duplicate,
                "request_id": request["request_id"],
                "acknowledgement": "delete_uncertain",
            }

        record_acknowledgement(
            self.state_directory,
            request["request_id"],
            "acked",
        )
        try:
            state = reconcile_request(
                self.state_directory,
                request["request_id"],
            )
            admission = state["states"]["admission"]
        except Exception as error:
            # The request and transport acknowledgement are already durable.
            # Preserve evidence, then stop this service iteration so a storage
            # or integrity fault cannot be silently bypassed.
            record_failure(
                self.state_directory,
                message_id=message_id,
                receive_count=receive_count,
                body=body,
                error=error,
            )
            raise
        return {
            "accepted": True,
            "duplicate": duplicate,
            "request_id": request["request_id"],
            "acknowledgement": "acked",
            "admission": admission,
        }

    def poll_once(self, *, wait_seconds=LONG_POLL_SECONDS):
        response = self.client.receive_message(
            QueueUrl=self.primary_url,
            MaxNumberOfMessages=1,
            WaitTimeSeconds=wait_seconds,
            VisibilityTimeout=VISIBILITY_TIMEOUT_SECONDS,
            AttributeNames=["ApproximateReceiveCount"],
        )
        messages = response.get("Messages", [])
        if not messages:
            reconcile_all(self.state_directory)
            self._advance_one_reviewed()
            return None
        result = self.handle_message(messages[0])
        reconcile_all(self.state_directory)
        self._advance_one_reviewed()
        return result

    def run(self):
        with dispatcher_lock(self.state_directory):
            reconcile_all(self.state_directory)
            while True:
                self.poll_once()


def _client():
    import boto3

    return boto3.client("sqs", region_name=AWS_REGION)


def _required(value, name):
    if not value:
        raise SystemExit(f"{name} is required")
    return value


def administrative_status(state_directory, primary_target, dead_letter_target, client):
    return {
        "queues": queue_status(client, primary_target, dead_letter_target),
        "ledger": ledger_summary(state_directory),
    }


def main(argv=None):
    parser = argparse.ArgumentParser(prog="host-deploy-gateway")
    parser.add_argument(
        "--state-directory",
        default=os.environ.get("ZOG_GATEWAY_STATE_DIRECTORY", DEFAULT_STATE_DIRECTORY),
    )
    commands = parser.add_subparsers(dest="command", required=True)

    run = commands.add_parser("run")
    run.add_argument(
        "--queue-target",
        default=os.environ.get("ZOG_BUILD_REQUEST_QUEUE_URL"),
    )
    run.add_argument(
        "--dead-letter-target",
        default=os.environ.get("ZOG_BUILD_DEAD_LETTER_QUEUE_URL"),
    )
    run.add_argument("--once", action="store_true")
    run.add_argument(
        "--advance-reviewed-generic", action="store_true",
        help="Explicit reviewed-operator opt-in to supervised generic stages",
    )
    run.add_argument(
        "--approved-task-catalogue",
        help="Absolute root-owned, readonly finite generic build catalogue",
    )
    run.add_argument(
        "--approved-task-catalogue-sha256",
        help="Exact separately reviewed catalogue SHA-256; prevents silent repin on restart",
    )

    status = commands.add_parser("queue-status")
    status.add_argument(
        "--queue-target",
        default=os.environ.get("ZOG_BUILD_REQUEST_QUEUE_URL"),
    )
    status.add_argument(
        "--dead-letter-target",
        default=os.environ.get("ZOG_BUILD_DEAD_LETTER_QUEUE_URL"),
    )

    claim = commands.add_parser("claim-handoff")
    claim.add_argument("checkpoint")

    release = commands.add_parser("release-handoff")
    release.add_argument("workspace_id")
    release.add_argument("output")

    adopt = commands.add_parser("adopt-workspace")
    adopt.add_argument("request_file")

    adoption_status = commands.add_parser("adoption-status")
    adoption_status.add_argument("operation_id")

    recover_rejected = commands.add_parser("recover-rejected-adoption")
    recover_rejected.add_argument("request_file")

    inspect = commands.add_parser("request")
    inspect.add_argument("request_id")

    dispatch_status = commands.add_parser("dispatch-status")
    dispatch_status.add_argument("request_id")

    dispatch_prepare = commands.add_parser("dispatch-prepare")
    dispatch_prepare.add_argument("request_id")
    dispatch_prepare.add_argument(
        "--task-catalogue",
        default=os.environ.get("ZOG_GATEWAY_TASK_CATALOGUE"),
    )

    dispatch_reconcile = commands.add_parser("dispatch-reconcile")
    dispatch_reconcile.add_argument("request_id")

    dispatch_submit = commands.add_parser("dispatch-submit")
    dispatch_submit.add_argument("request_id")

    dispatch_observe = commands.add_parser("dispatch-observe")
    dispatch_observe.add_argument("request_id")

    generic_step = commands.add_parser("generic-advance")
    generic_step.add_argument("request_id")
    generic_read = commands.add_parser("generic-status")
    generic_read.add_argument("request_id")
    progress_cmd = commands.add_parser("generic-progress")
    progress_cmd.add_argument("request_id")

    commands.add_parser("reconcile")
    history = commands.add_parser("historical-inspect", help="Read-only gateway request evidence inspection")
    history.add_argument("request_id", nargs="?")
    retirement = commands.add_parser("historical-retire", help="Retire one independently reviewed obsolete request")
    retirement.add_argument("request_id")
    retirement.add_argument("--evidence-sha256", required=True)
    retirement.add_argument("--review-reference", required=True)
    retirement.add_argument("--confirm-obsolete", required=True, action="store_true",
                            help="Confirm no outstanding operation after independent owner review")

    missing = commands.add_parser("dispatch-retire-missing-receipt",
        help="Retire one submitted SSM dispatch with unavailable receipt; remote outcome remains unknown")
    missing.add_argument("request_id")
    missing.add_argument("--command-id", required=True)
    missing.add_argument("--evidence-sha256", required=True,
                         help="Exact historical-inspect evidence digest")
    missing.add_argument("--observation-file", required=True,
                         help="Private reviewed missing-receipt and stopped-target evidence JSON")
    missing.add_argument("--observation-sha256", required=True,
                         help="Exact raw SHA-256 of observation-file")
    missing.add_argument("--review-reference", required=True)
    missing.add_argument("--reason", required=True)
    missing.add_argument("--confirm-unknown-outcome", required=True, action="store_true",
                         help="Confirm permanent exclusion without claiming a remote result")

    successor = commands.add_parser("dispatch-supersede-retirement",
        help="Preserve a verified predecessor retirement after a later unavailable SSM observation")
    successor.add_argument("request_id")
    successor.add_argument("--command-id", required=True)
    successor.add_argument("--evidence-sha256", required=True, help="Exact current evidence digest")
    successor.add_argument("--predecessor-marker-sha256", required=True)
    successor.add_argument("--predecessor-evidence-sha256", required=True)
    successor.add_argument("--predecessor-manifest-file", required=True,
                           help="Complete original historical-inspect evidence array")
    successor.add_argument("--observation-file", required=True, help="Private reviewed evidence JSON")
    successor.add_argument("--observation-sha256", required=True)
    successor.add_argument("--review-reference", required=True)
    successor.add_argument("--reason", required=True)
    successor.add_argument("--confirm-unknown-outcome", required=True, action="store_true")
    successor.add_argument("--dry-run", action="store_true",
                           help="Read-only verification; no receipt or lock creation")

    project_plan = commands.add_parser("historical-project-prepare",
        help="Read-only preparation of the fixed historical Project observation")
    project_plan.add_argument("request_id")
    project_plan.add_argument("--evidence-sha256", required=True)
    project_reconcile = commands.add_parser("historical-project-reconcile",
        help="Bind authenticated existing released Project readback; never submit")
    project_reconcile.add_argument("request_id")
    project_reconcile.add_argument("--evidence-sha256", required=True)
    project_reconcile.add_argument("--inspection-command-id", required=True)
    project_reconcile.add_argument("--review-reference", required=True)
    project_reconcile.add_argument("--confirm-release", action="store_true", required=True)
    project_reconcile.add_argument("--reviewed-script-sha256",
        help="Exact separately reviewed pre-existing read-only inspection script digest")

    from .operator_commands import add_commands, dispatch_cli
    add_commands(commands)
    arguments = parser.parse_args(argv)
    state_directory = Path(arguments.state_directory)
    if dispatch_cli(arguments, state_directory):
        return

    if arguments.command == "dispatch-retire-missing-receipt":
        from .missing_receipt import read_observation, retire
        print(json.dumps(retire(
            state_directory, arguments.request_id,
            command_id=arguments.command_id, evidence_sha256=arguments.evidence_sha256,
            observation_json=read_observation(arguments.observation_file),
            observation_sha256=arguments.observation_sha256,
            review_reference=arguments.review_reference, reason=arguments.reason,
            confirm_unknown=arguments.confirm_unknown_outcome,
        ), sort_keys=True))
        return

    if arguments.command == "dispatch-supersede-retirement":
        from .retirement_supersession import read_manifest, supersede
        from .missing_receipt import read_observation
        print(json.dumps(supersede(
            state_directory, arguments.request_id, command_id=arguments.command_id,
            evidence_sha256=arguments.evidence_sha256,
            predecessor_marker_sha256=arguments.predecessor_marker_sha256,
            predecessor_evidence_sha256=arguments.predecessor_evidence_sha256,
            predecessor_manifest=read_manifest(arguments.predecessor_manifest_file),
            observation_json=read_observation(arguments.observation_file),
            observation_sha256=arguments.observation_sha256,
            review_reference=arguments.review_reference, reason=arguments.reason,
            confirm_unknown=arguments.confirm_unknown_outcome, dry_run=arguments.dry_run,
        ), sort_keys=True))
        return

    if arguments.command == "historical-project-prepare":
        from .historical_project import prepare
        print(json.dumps(prepare(state_directory, arguments.request_id,
                                 evidence_sha256=arguments.evidence_sha256), sort_keys=True))
        return
    if arguments.command == "historical-project-reconcile":
        from .historical_project import reconcile
        print(json.dumps(reconcile(
            state_directory, arguments.request_id,
            evidence_sha256=arguments.evidence_sha256,
            inspection_command_id=arguments.inspection_command_id,
            review_reference=arguments.review_reference,
            confirm_release=arguments.confirm_release,
            reviewed_script_sha256=arguments.reviewed_script_sha256), sort_keys=True))
        return

    if arguments.command == "historical-inspect":
        print(json.dumps(inspect_historical(state_directory, arguments.request_id), sort_keys=True))
        return
    if arguments.command == "historical-retire":
        print(json.dumps(retire_historical(
            state_directory, arguments.request_id,
            evidence_sha256=arguments.evidence_sha256,
            review_reference=arguments.review_reference,
            confirm_obsolete=arguments.confirm_obsolete,
        ), sort_keys=True))
        return

    if arguments.command in {"run", "queue-status"}:
        primary = _required(arguments.queue_target, "primary queue target")
        dead_letter = _required(
            arguments.dead_letter_target, "dead-letter queue target"
        )
        if arguments.command == "queue-status":
            client = _client()
            print(
                json.dumps(
                    administrative_status(
                        state_directory, primary, dead_letter, client
                    ),
                    sort_keys=True,
                )
            )
            return
        if (arguments.approved_task_catalogue or
                arguments.approved_task_catalogue_sha256) and not arguments.advance_reviewed_generic:
            parser.error("reviewed generic catalogue requires explicit opt-in")
        catalogue = None
        digest = None
        if arguments.advance_reviewed_generic:
            if not (arguments.approved_task_catalogue and
                    arguments.approved_task_catalogue_sha256):
                parser.error("opt-in requires catalogue path and reviewed SHA-256")
            catalogue, digest = load_task_catalogue(
                arguments.approved_task_catalogue, require_root_owned=True)
            if digest != arguments.approved_task_catalogue_sha256:
                parser.error("reviewed catalogue digest differs from supervisor policy")
        # Do not allocate any AWS client until root-owned approval is verified.
        client = _client()
        consumer = GatewayConsumer(
            state_directory, primary, dead_letter, client=client,
            approved_generic_catalogue=catalogue,
            approved_catalogue_identity=digest,
            approved_catalogue_path=arguments.approved_task_catalogue,
        )
        if arguments.once:
            with dispatcher_lock(state_directory):
                result = consumer.poll_once(wait_seconds=0)
            print(json.dumps(result, sort_keys=True))
            return
        consumer.run()
        return

    if arguments.command == "claim-handoff":
        print(
            json.dumps(
                claim_handoff(state_directory, arguments.checkpoint),
                sort_keys=True,
            )
        )
        return

    if arguments.command == "release-handoff":
        print(
            json.dumps(
                release_handoff(
                    state_directory,
                    arguments.workspace_id,
                    arguments.output,
                ),
                sort_keys=True,
            )
        )
        return

    if arguments.command == "adopt-workspace":
        request = load_adoption_request(arguments.request_file)
        print(
            json.dumps(
                adopt_workspace(state_directory, request),
                sort_keys=True,
            )
        )
        return

    if arguments.command == "adoption-status":
        print(
            json.dumps(
                load_adoption(state_directory, arguments.operation_id),
                sort_keys=True,
            )
        )
        return

    if arguments.command == "recover-rejected-adoption":
        request = load_adoption_request(arguments.request_file)
        print(
            json.dumps(
                recover_rejected_adoption(state_directory, request),
                sort_keys=True,
            )
        )
        return

    if arguments.command == "request":
        print(
            json.dumps(
                load_request(state_directory, arguments.request_id),
                sort_keys=True,
            )
        )
        return

    if arguments.command == "dispatch-status":
        print(
            json.dumps(
                load_dispatch(state_directory, arguments.request_id),
                sort_keys=True,
            )
        )
        return

    if arguments.command == "dispatch-prepare":
        catalogue = None
        catalogue_identity = None
        if arguments.task_catalogue:
            catalogue, catalogue_identity = load_task_catalogue(
                arguments.task_catalogue, require_root_owned=True
            )
        state, record = prepare_image_build_dispatch(
            state_directory,
            arguments.request_id,
            task_catalogue=catalogue,
            task_catalogue_identity=catalogue_identity,
        )
        print(
            json.dumps(
                {"states": state["states"], "dispatch": record},
                sort_keys=True,
            )
        )
        return

    if arguments.command == "dispatch-reconcile":
        state = reconcile_dispatch(
            state_directory,
            arguments.request_id,
        )
        print(json.dumps({"states": state["states"]}, sort_keys=True))
        return

    if arguments.command == "dispatch-submit":
        state, record = submit_prepared(
            state_directory,
            arguments.request_id,
        )
        print(
            json.dumps(
                {"states": state["states"], "dispatch": record},
                sort_keys=True,
            )
        )
        return

    if arguments.command == "dispatch-observe":
        state, observation, result = observe_submitted(
            state_directory,
            arguments.request_id,
        )
        print(
            json.dumps(
                {
                    "states": state["states"],
                    "observation": observation,
                    "remote_result": result,
                },
                sort_keys=True,
            )
        )
        return

    if arguments.command == "generic-progress":
        print(json.dumps(
            generic_progress(state_directory, arguments.request_id),
            sort_keys=True,
        ))
        return

    if arguments.command in {"generic-advance", "generic-status"}:
        # Intentional supervised operator action; no SQS consumer side effect.
        with dispatcher_lock(state_directory):
            value = (advance_generic(state_directory, arguments.request_id)
                     if arguments.command == "generic-advance"
                     else generic_status(state_directory, arguments.request_id))
        print(json.dumps(value, sort_keys=True))
        return

    if arguments.command == "reconcile":
        with dispatcher_lock(state_directory):
            result = reconcile_all(state_directory)
        print(json.dumps({"requests": len(result)}, sort_keys=True))
        return


if __name__ == "__main__":
    main()
