"""Registry custody and no-replay tests, using a transport fixture only."""
from contextlib import redirect_stdout
import importlib.util
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import threading
import unittest
from unittest.mock import Mock, patch

from zog.host_deploy import checkpoint
from zog.host_deploy.gateway import operator_commands as operator
from zog.host_deploy.gateway.ledger import claim_handoff, release_handoff
from zog.host_deploy.workspace import initialize, locked, save

REQUEST = 'a' * 32
RUN = 'b' * 32
COMMAND = '2bd6a7b5-b67d-4c7b-87ed-965fff073db0'


class Transport:
    def __init__(self, host):
        self.host = host
        self.sent = []
        self.outcome = COMMAND
        self.result = {'CommandId': COMMAND, 'InstanceId': host['instance_id'],
                       'Status': 'Success', 'ResponseCode': 0, 'StandardOutputContent': 'ok'}

    def submit_command(self, script, seconds):
        self.sent.append((script, seconds))
        if isinstance(self.outcome, BaseException):
            raise self.outcome
        return self.outcome

    def inspect_command(self, identifier):
        if identifier != COMMAND:
            raise AssertionError('unexpected identity')
        return self.result


class RegistryTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.base = Path(self.tmp.name)
        self.root = self.base / 'registry'
        self.root.mkdir(mode=0o700)
        self.source = self.base / 'client'
        self.workspace = initialize(self.source, 'selected', None, 'us-east-1')
        self.wid = self.workspace['workspace_id']
        self.host = {'workspace_id': self.wid, 'account_id': '123456789012',
                     'region': 'us-east-1', 'profile': None, 'instance_id': 'i-12345678901234567'}
        save(self.source / 'host.json', self.host)
        save(self.source / 'launch.json', {'instance_id': self.host['instance_id'],
                                          'account_id': self.host['account_id']})
        job = 'c' * 32
        save(self.source / 'jobs' / 'existing.json', {
            'job_id': job, 'host': self.host, 'name': 'existing',
            'remote_directory': '/var/lib/host-deploy/jobs/' + job,
            'unit': 'host-deploy-job-' + job + '.service', 'state': 'submitted'})
        self.manifest = {'run_id': RUN, 'host': self.host, 'source_sha256': 'd' * 64,
                         'remote_directory': '/var/lib/host-deploy/' + RUN,
                         'command_ids': [COMMAND], 'recovery_command_ids': ['older-id']}
        external = self.base / 'manifest.json'
        external.write_text(json.dumps(self.manifest))
        self.archive = self.base / 'handoff.zip'
        checkpoint.export(self.source, self.archive, handoff=True, run_manifests=[external])
        self.claim = claim_handoff(self.root, self.archive)
        self.server = Path(self.claim['workspace'])
        self.transport = Transport(self.host)
        self.factory = Mock(return_value=self.transport)

    def enable(self):
        operator.enable(self.root, self.wid, transport_factory=self.factory)

    def submit(self, script='echo hello', **kwargs):
        return operator.submit(self.root, self.wid, REQUEST, script, 120,
                               transport_factory=self.factory, **kwargs)

    def status(self, **kwargs):
        return operator.command_status(self.root, self.wid, REQUEST,
                                       transport_factory=self.factory, **kwargs)

    def test_two_independent_clients_and_restart(self):
        self.enable()
        submitted = self.submit()
        self.assertEqual(submitted['command_id'], COMMAND)
        # A fresh interpreter has neither client workspace nor transport object.
        # This also proves the persisted record does not require a process cache.
        from zog.host_deploy.gateway import operator_commands
        src = str(Path(operator_commands.__file__).resolve().parents[3])
        code = ('import json,sys; from zog.host_deploy.gateway.operator_commands '
                'import command_status; print(json.dumps(command_status(*sys.argv[1:])))')
        independent = self.base / 'other-client'
        independent.mkdir()
        response = subprocess.check_output([sys.executable, '-c', code,
                                            str(self.root), self.wid, REQUEST],
                                           cwd=independent,
                                           env={**os.environ, 'PYTHONPATH': src}, text=True)
        self.assertEqual(json.loads(response), submitted)
        self.assertEqual(list(independent.iterdir()), [])
        self.assertEqual(operator.workspaces(self.root), {'workspaces': [self.wid]})
        self.assertEqual(operator.workspace_status(self.root, self.wid)['commands'][0]['command_id'], COMMAND)
        self.assertEqual(self.status(observe=True)['observation']['Status'], 'Success')
        self.transport.result = None
        observed = self.status(observe=True)
        self.assertEqual(observed['last_observation_state'], 'not_visible')
        self.assertEqual(observed['observation']['Status'], 'Success')
        self.assertEqual(self.submit()['command_id'], COMMAND)
        self.assertEqual(self.transport.sent, [('echo hello', 120)])

    def test_conflicting_duplicate_and_concurrent_clients(self):
        self.enable()
        entered, resume = threading.Event(), threading.Event()
        original = self.transport.submit_command
        def blocked(script, seconds):
            entered.set()
            if not resume.wait(5):
                raise RuntimeError('test synchronization failed')
            return original(script, seconds)
        self.transport.submit_command = blocked
        values = []
        first = threading.Thread(target=lambda: values.append(self.submit()))
        first.start()
        try:
            self.assertTrue(entered.wait(5))
            with self.assertRaisesRegex(RuntimeError, 'workspace lock'):
                self.submit()
        finally:
            resume.set()
            first.join(5)
        self.assertEqual(values[0]['command_id'], COMMAND)
        self.assertEqual(self.submit()['command_id'], COMMAND)
        with self.assertRaisesRegex(RuntimeError, 'different submission intent'):
            self.submit('different command')
        self.assertEqual(len(self.transport.sent), 1)

    def test_uncertain_after_transport_exception_and_lost_process(self):
        self.enable()
        self.transport.outcome = OSError('response lost')
        self.assertEqual(self.submit()['phase'], 'submission_uncertain')
        self.assertIsNone(self.status()['command_id'])
        self.assertEqual(self.submit()['phase'], 'submission_uncertain')
        self.assertEqual(len(self.transport.sent), 1)

    def test_interrupted_before_durable_command_id(self):
        self.enable()
        self.transport.outcome = SystemExit('interruption after send')
        with self.assertRaises(SystemExit):
            self.submit()
        path = self.server / 'commands' / (REQUEST + '.json')
        self.assertEqual(json.loads(path.read_text())['phase'], 'submitting')
        self.assertEqual(self.status()['phase'], 'submission_uncertain')
        self.assertEqual(self.submit()['phase'], 'submission_uncertain')
        self.assertEqual(len(self.transport.sent), 1)

    def test_actual_process_loss_during_submission(self):
        self.enable()
        src = str(Path(operator.__file__).resolve().parents[3])
        # os._exit bypasses all Python finally/except cleanup. The kernel
        # releases the workspace flock, but the pre-send intent must survive.
        code = """
import os, sys
from zog.host_deploy.gateway.operator_commands import submit
class Transport:
    def __init__(self, host):
        pass
    def submit_command(self, script, seconds):
        os._exit(73)
submit(*sys.argv[1:], transport_factory=Transport)
"""
        child = subprocess.run([sys.executable, '-c', code, str(self.root), self.wid,
                                REQUEST, 'echo hello'],
                               env={**os.environ, 'PYTHONPATH': src}, check=False)
        self.assertEqual(child.returncode, 73)
        self.assertEqual(self.status()['phase'], 'submission_uncertain')
        self.assertEqual(self.submit()['phase'], 'submission_uncertain')
        self.assertEqual(self.transport.sent, [])

    def test_preparation_failure_can_retry_without_duplicate(self):
        self.enable()
        self.factory.side_effect = OSError('preflight unavailable')
        with self.assertRaises(OSError):
            self.submit()
        self.assertEqual(self.status()['phase'], 'prepared')
        self.assertEqual(self.transport.sent, [])
        self.factory.side_effect = None
        self.assertEqual(self.submit()['phase'], 'submitted')
        self.assertEqual(len(self.transport.sent), 1)

    def test_handoff_retains_identity_jobs_runs_and_command_records(self):
        self.assertEqual(operator.workspace_status(self.root, self.wid)['jobs'], ['existing'])
        self.assertEqual(operator.run_status(self.root, self.wid, RUN), self.manifest)
        with self.assertRaisesRegex(RuntimeError, 'retired'):
            with locked(self.source):
                pass
        self.enable()
        self.assertEqual(operator.run_observe(self.root, self.wid, RUN, COMMAND,
                                             transport_factory=self.factory)['observation']['Status'], 'Success')
        with self.assertRaisesRegex(RuntimeError, 'not retained'):
            operator.run_observe(self.root, self.wid, RUN, 'invented', transport_factory=self.factory)
        self.submit()
        # Retrying the initial claim cannot overwrite subsequently created state.
        self.assertEqual(claim_handoff(self.root, self.archive), self.claim)
        archive = self.base / 'second.zip'
        release_handoff(self.root, self.wid, archive)
        other = self.base / 'other-registry'
        other.mkdir(mode=0o700)
        claim_handoff(other, archive)
        self.assertFalse(operator.workspace_status(other, self.wid)['enabled'])
        operator.enable(other, self.wid, transport_factory=self.factory)
        self.assertEqual(operator.command_status(other, self.wid, REQUEST)['command_id'], COMMAND)
        self.assertEqual(operator.run_status(other, self.wid, RUN), self.manifest)
        with self.assertRaises(RuntimeError):
            operator.workspace_status(self.root, self.wid)

    def test_claim_recovery_preserves_noncanonical_source_bytes(self):
        # A valid existing JSON file may not have been serialized by save().
        other = self.base / 'original-with-compact-json'
        ws = initialize(other, 'compact', None, self.host['region'])
        host = {**self.host, 'workspace_id': ws['workspace_id'], 'instance_id': 'i-compact'}
        raw = json.dumps(host, separators=(',', ':')).encode()
        (other / 'host.json').write_bytes(raw)
        save(other / 'launch.json', {'instance_id': host['instance_id'],
                                    'account_id': host['account_id']})
        archive = self.base / 'compact.zip'
        checkpoint.export(other, archive, handoff=True)
        from zog.host_deploy.gateway import ledger
        real_save = ledger.save
        def interrupted(path, value):
            if Path(path).name == 'gateway-owner.json':
                raise SystemExit('process stopped following workspace restore')
            return real_save(path, value)
        with patch.object(ledger, 'save', side_effect=interrupted):
            with self.assertRaises(SystemExit):
                claim_handoff(self.root, archive)
        claimed = claim_handoff(self.root, archive)
        self.assertTrue(claimed['owned'])
        self.assertEqual((Path(claimed['workspace']) / 'host.json').read_bytes(), raw)

    def test_claim_hard_exit_before_and_after_atomic_publication(self):
        # The before-publication and after-publication boundaries both use
        # real os._exit, bypassing cleanup. The old gap between reserving an
        # empty target and replacing it is removed by RENAME_NOREPLACE.
        src = str(Path(operator.__file__).resolve().parents[3])
        code = """
import os, sys
from pathlib import Path
from zog.host_deploy import checkpoint
from zog.host_deploy.gateway.ledger import claim_handoff
real = checkpoint._publish_restore
def stop(staging, target):
    assert (staging / 'host.json').is_file()
    assert not target.exists()
    if sys.argv[3] == 'before':
        os._exit(77)
    real(staging, target)
    assert (target / 'host.json').is_file()
    os._exit(78)
checkpoint._publish_restore = stop
claim_handoff(sys.argv[1], sys.argv[2])
"""
        for boundary, exitcode in [('before', 77), ('after', 78)]:
            with self.subTest(boundary=boundary):
                source = self.base / ('source-' + boundary)
                workspace = initialize(source, boundary, None, self.host['region'])
                wid = workspace['workspace_id']
                host = {**self.host, 'workspace_id': wid, 'instance_id': 'i-' + boundary}
                raw = json.dumps(host, separators=(',', ':')).encode()
                (source / 'host.json').write_bytes(raw)
                save(source / 'launch.json', {'instance_id': host['instance_id'],
                                               'account_id': host['account_id']})
                archive = self.base / (boundary + '.zip')
                checkpoint.export(source, archive, handoff=True)
                child = subprocess.run([sys.executable, '-c', code, str(self.root),
                                        str(archive), boundary], env={**os.environ, 'PYTHONPATH': src})
                self.assertEqual(child.returncode, exitcode)
                self.assertTrue((source / 'retired.json').is_file())
                target = self.root / 'workspaces' / wid
                owner = self.root / 'ownership' / (wid + '.json')
                self.assertEqual(json.loads(owner.read_text())['phase'], 'prepared')
                if boundary == 'before':
                    self.assertFalse(target.exists())
                    self.assertTrue(any(p.read_bytes() == raw for p in
                                        (self.root / 'workspaces').glob('.restore-*/host.json')))
                    # Unpublished staging is not an owner, but the durable
                    # prepared claim still reserves that exact Host identity.
                    competing = self.base / 'competing-before'
                    other = initialize(competing, 'competing-before', None, host['region'])
                    save(competing / 'host.json', {**host, 'workspace_id': other['workspace_id']})
                    save(competing / 'launch.json', {'instance_id': host['instance_id'],
                                                     'account_id': host['account_id']})
                    other_archive = self.base / 'competing-before.zip'
                    checkpoint.export(competing, other_archive, handoff=True)
                    with self.assertRaisesRegex(RuntimeError, 'another prepared gateway workspace'):
                        claim_handoff(self.root, other_archive)
                    if importlib.util.find_spec('boto3'):
                        from zog.host_deploy.gateway.adoption import _ownership_conflicts, AdoptionConflict
                        with self.assertRaisesRegex(AdoptionConflict, 'another prepared gateway workspace'):
                            _ownership_conflicts(self.root, {**host,
                                'workspace_id': other['workspace_id'], 'operation_id': 'f' * 32})
                else:
                    self.assertEqual((target / 'host.json').read_bytes(), raw)
                claimed = claim_handoff(self.root, archive)
                self.assertTrue(claimed['owned'])
                _, files = checkpoint.read_checkpoint(archive)
                for name, data in files.items():
                    self.assertEqual((target / name).read_bytes(), data)
                self.assertEqual(claim_handoff(self.root, archive), claimed)
                self.assertTrue((source / 'retired.json').is_file())

    def test_hard_exit_after_marker_status_is_read_only_and_exact_retry(self):
        source = self.base / 'source-marker'
        ws = initialize(source, 'marker', None, self.host['region'])
        wid = ws['workspace_id']
        host = {**self.host, 'workspace_id': wid, 'instance_id': 'i-marker'}
        (source / 'host.json').write_text(json.dumps(host, separators=(',', ':')))
        save(source / 'launch.json', {'instance_id': host['instance_id'],
                                     'account_id': host['account_id']})
        save(source / 'jobs' / 'retained.json', {
            'job_id': 'd' * 32, 'host': host, 'name': 'retained',
            'remote_directory': '/var/lib/host-deploy/jobs/' + 'd' * 32,
            'unit': 'host-deploy-job-' + 'd' * 32 + '.service', 'state': 'submitted'})
        archive = self.base / 'marker.zip'
        checkpoint.export(source, archive, handoff=True)
        src = str(Path(operator.__file__).resolve().parents[3])
        code = """
import os, sys
from pathlib import Path
from zog.host_deploy.gateway import ledger
real = ledger.save
def stop(path, value):
    if Path(path).parent.name == 'ownership' and value.get('phase') == 'owned':
        # The marker is already published and its parent fsynced.
        assert (Path(sys.argv[1]) / 'workspaces' / value['workspace_id'] / 'gateway-owner.json').is_file()
        os._exit(79)
    real(path, value)
ledger.save = stop
ledger.claim_handoff(sys.argv[1], sys.argv[2])
"""
        child = subprocess.run([sys.executable, '-c', code, str(self.root), str(archive)],
                               env={**os.environ, 'PYTHONPATH': src})
        self.assertEqual(child.returncode, 79)
        target = self.root / 'workspaces' / wid
        owner = self.root / 'ownership' / (wid + '.json')
        original_owner = owner.read_bytes()
        self.assertEqual(json.loads(original_owner)['phase'], 'prepared')
        self.assertTrue((target / 'gateway-owner.json').is_file())
        self.assertTrue((source / 'retired.json').is_file())
        before = {p.relative_to(target): p.read_bytes() for p in target.rglob('*') if p.is_file()}
        self.assertNotIn(wid, operator.workspaces(self.root)['workspaces'])
        with self.assertRaisesRegex(RuntimeError, 'not owned'):
            operator.workspace_status(self.root, wid)
        with self.assertRaisesRegex(RuntimeError, 'not owned'):
            operator.enable(self.root, wid, transport_factory=self.factory)
        self.factory.assert_not_called()
        if importlib.util.find_spec('boto3'):
            args = ['host-deploy-gateway', '--state-directory', str(self.root)]
            listed = subprocess.check_output(args + ['registry-workspaces'], text=True)
            self.assertNotIn(wid, json.loads(listed)['workspaces'])
            refused = subprocess.run(args + ['registry-status', wid], capture_output=True, text=True)
            self.assertNotEqual(refused.returncode, 0)
            self.assertIn('not owned', refused.stderr)
        self.assertEqual(owner.read_bytes(), original_owner)
        self.assertEqual({p.relative_to(target): p.read_bytes() for p in target.rglob('*') if p.is_file()}, before)
        self.assertFalse((target / 'workspace.lock').exists())
        claimed = claim_handoff(self.root, archive)
        self.assertTrue(claimed['owned'])
        self.assertEqual(json.loads(owner.read_text())['phase'], 'owned')
        for name, data in checkpoint.read_checkpoint(archive)[1].items():
            self.assertEqual((target / name).read_bytes(), data)
        self.assertTrue((source / 'retired.json').is_file())
        self.assertIn(wid, operator.workspaces(self.root)['workspaces'])
        self.assertEqual(operator.workspace_status(self.root, wid)['jobs'], ['retained'])
        self.assertEqual(claim_handoff(self.root, archive), claimed)

    def test_hard_exit_before_marker_rename_preserves_exact_archive(self):
        # Even a crash inside save(), immediately before its atomic rename,
        # must not leave an unexpected temporary file in the restored tree.
        source = self.base / 'source-marker-stage'
        ws = initialize(source, 'marker-stage', None, self.host['region'])
        wid = ws['workspace_id']
        host = {**self.host, 'workspace_id': wid, 'instance_id': 'i-marker-stage'}
        save(source / 'host.json', host)
        save(source / 'launch.json', {'instance_id': host['instance_id'],
                                     'account_id': host['account_id']})
        archive = self.base / 'marker-stage.zip'
        checkpoint.export(source, archive, handoff=True)
        src = str(Path(operator.__file__).resolve().parents[3])
        code = """
import os, sys
from pathlib import Path
from zog.host_deploy.gateway.ledger import claim_handoff
real = os.replace
def stop(source, target):
    if Path(target).name == 'gateway-owner.json':
        assert Path(source).is_file()
        os._exit(80)
    return real(source, target)
os.replace = stop
claim_handoff(sys.argv[1], sys.argv[2])
"""
        child = subprocess.run([sys.executable, '-c', code, str(self.root), str(archive)],
                               env={**os.environ, 'PYTHONPATH': src})
        self.assertEqual(child.returncode, 80)
        target = self.root / 'workspaces' / wid
        owner = self.root / 'ownership' / (wid + '.json')
        self.assertEqual(json.loads(owner.read_text())['phase'], 'prepared')
        expected = checkpoint.read_checkpoint(archive)[1]
        self.assertEqual({p.relative_to(target).as_posix(): p.read_bytes()
                          for p in target.rglob('*') if p.is_file()}, expected)
        self.assertTrue(any((self.root / 'workspaces').glob('.handoff-marker-*/.gateway-owner.json-*')))
        self.assertNotIn(wid, operator.workspaces(self.root)['workspaces'])
        with self.assertRaisesRegex(RuntimeError, 'not owned'):
            operator.workspace_status(self.root, wid)
        self.assertTrue(claim_handoff(self.root, archive)['owned'])
        self.assertTrue((source / 'retired.json').exists())
        for name, data in expected.items():
            self.assertEqual((target / name).read_bytes(), data)

    def test_atomic_restore_refuses_competing_empty_destination(self):
        source = self.base / 'empty-source'
        ws = initialize(source, 'empty', None, self.host['region'])
        host = {**self.host, 'workspace_id': ws['workspace_id'], 'instance_id': 'i-empty'}
        save(source / 'host.json', host)
        save(source / 'launch.json', {'instance_id': host['instance_id'], 'account_id': host['account_id']})
        archive = self.base / 'empty.zip'
        checkpoint.export(source, archive, handoff=True)
        target = self.root / 'workspaces' / ws['workspace_id']
        real = checkpoint._publish_restore
        def competing(staging, destination):
            # An independent existing empty path is not our reservation.
            destination.mkdir(mode=0o700)
            return real(staging, destination)
        with patch.object(checkpoint, '_publish_restore', side_effect=competing):
            with self.assertRaisesRegex(ValueError, 'new destination'):
                claim_handoff(self.root, archive)
        self.assertTrue(target.is_dir())
        self.assertEqual(list(target.iterdir()), [])
        with self.assertRaisesRegex(RuntimeError, 'unverified handoff destination'):
            claim_handoff(self.root, archive)
        self.assertEqual(list(target.iterdir()), [])
        self.assertTrue((source / 'retired.json').is_file())

    def test_rejects_second_workspace_for_same_registered_instance(self):
        other = self.base / 'competing'
        workspace = initialize(other, 'competing', None, self.host['region'])
        conflicting = {**self.host, 'workspace_id': workspace['workspace_id']}
        save(other / 'host.json', conflicting)
        save(other / 'launch.json', {'instance_id': conflicting['instance_id'],
                                    'account_id': conflicting['account_id']})
        archive = self.base / 'competing.zip'
        checkpoint.export(other, archive, handoff=True)
        with self.assertRaisesRegex(RuntimeError, 'already claimed'):
            claim_handoff(self.root, archive)
        self.assertFalse((self.root / 'ownership' / (workspace['workspace_id'] + '.json')).exists())
        self.assertFalse((self.root / 'workspaces' / workspace['workspace_id']).exists())
        self.assertEqual(operator.workspace_status(self.root, self.wid)['instance_id'],
                         self.host['instance_id'])

    def test_absent_and_disabled_workspace_never_submit(self):
        with self.assertRaisesRegex(RuntimeError, 'explicitly enabled'):
            self.submit()
        other = 'e' * 32
        with self.assertRaisesRegex(RuntimeError, 'no host will be created'):
            operator.enable(self.root, other, transport_factory=self.factory)
        self.assertFalse((self.root / 'workspaces' / other).exists())
        self.factory.assert_not_called()

    def test_changed_host_selection_and_record_are_refused(self):
        self.enable()
        self.submit()
        path = self.server / 'commands' / (REQUEST + '.json')
        original = json.loads(path.read_text())
        value = json.loads(path.read_text())
        value['intent']['script'] = 'tampered'
        save(path, value)
        with self.assertRaisesRegex(ValueError, 'intent or host identity differs'):
            self.status()
        save(path, original)
        save(self.server / 'host.json', {**self.host, 'instance_id': 'i-different'})
        with self.assertRaisesRegex(RuntimeError, 'selection differs'):
            self.status()
        self.assertEqual(len(self.transport.sent), 1)

    @unittest.skipUnless(importlib.util.find_spec('boto3'), 'requires installed SSM dependency')
    def test_actual_gateway_operator_cli(self):
        from zog.host_deploy.gateway.consumer import main
        args = ['--state-directory', str(self.root)]
        with patch('zog.host_deploy.runner.Host', self.factory):
            with redirect_stdout(io.StringIO()):
                main(args + ['registry-enable', self.wid])
            output = io.StringIO()
            with redirect_stdout(output), patch('sys.stdin', io.TextIOWrapper(io.BytesIO(b'echo hello'))):
                main(args + ['registry-command-submit', self.wid, REQUEST])
            self.assertEqual(json.loads(output.getvalue())['command_id'], COMMAND)
        # Invoke the installed console script in a new client process.
        output = subprocess.check_output(
            ['host-deploy-gateway', *args, 'registry-command-status', self.wid, REQUEST],
            text=True)
        self.assertEqual(json.loads(output)['command_id'], COMMAND)
        self.assertEqual(self.transport.sent, [('echo hello', 120)])

    @unittest.skipUnless(importlib.util.find_spec('boto3'), 'requires installed SSM dependency')
    def test_existing_direct_ssm_transport_is_unchanged(self):
        from zog.host_deploy.runner import Host
        host = Host.__new__(Host)
        host.instance = self.host['instance_id']
        host.commands = []
        host.on_command = None
        host.ownership_guard = None
        host.ssm_mutation = Mock()
        host.ssm_mutation.send_command.return_value = {'Command': {'CommandId': COMMAND}}
        host.ssm = Mock()
        host.ssm.get_command_invocation.return_value = self.transport.result
        self.assertEqual(host.submit_command('echo hello', 120), COMMAND)
        host.ssm_mutation.send_command.assert_called_once_with(
            InstanceIds=[host.instance], DocumentName='AWS-RunShellScript',
            TimeoutSeconds=60, Parameters={'commands': ['echo hello'], 'executionTimeout': ['120']})
        self.assertEqual(host.commands, [COMMAND])
        self.assertEqual(host.inspect_command(COMMAND), self.transport.result)
        host.ssm.get_command_invocation.assert_called_once_with(CommandId=COMMAND, InstanceId=host.instance)
        host.ownership_guard = {'test': 'guard'}
        guarded = host._guarded_script('echo must-not-run')
        self.assertIn(' || exit $?\n', guarded)
        local_marker = self.base / 'ownership.json'
        guarded = guarded.replace('/var/lib/host-deploy/ownership.json', str(local_marker))
        refused = subprocess.run(['sh', '-c', guarded], capture_output=True, text=True)
        self.assertNotEqual(refused.returncode, 0)
        self.assertNotIn('must-not-run', refused.stdout)
        save(local_marker, {'test': 'guard'})
        accepted = subprocess.run(['sh', '-c', guarded], capture_output=True, text=True)
        self.assertEqual(accepted.returncode, 0)
        self.assertEqual(accepted.stdout.strip(), 'must-not-run')


if __name__ == '__main__':
    unittest.main()
