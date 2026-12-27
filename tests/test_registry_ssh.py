"""Isolated source tests; never contact a configured native Host."""
import importlib.util
import json
import os
from pathlib import Path
import pwd
import subprocess
import tempfile
import threading
import time
import unittest
from unittest.mock import Mock, patch

from zog.host_deploy import checkpoint
from zog.host_deploy.command_records import digest, intent
from zog.host_deploy.gateway import operator_commands as operator
from zog.host_deploy.gateway.ledger import claim_handoff
from zog.host_deploy.workspace import initialize, save
from zog.host_deploy.ssh_target import Target, execute
from zog.host_deploy.ssh_transport import SSHTransport, command_id, payload

WID = 'a' * 32
TID = 'b' * 32
REQ = 'c' * 32


class SSHRegression(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.base = Path(self.temp.name)
        self.registry = self.base / 'registry'
        self.target_root = self.base / 'target'
        self.registry.mkdir(mode=0o700)
        self.target_root.mkdir(mode=0o700)
        path = self.base / 'key'
        subprocess.run(['/usr/bin/ssh-keygen', '-q', '-t', 'ed25519', '-N', '', '-f', str(path)], check=True)
        self.host = {'workspace_id': WID, 'target_id': TID, 'transport': 'ssh', 'endpoint': '127.0.0.1',
                     'port': 22001, 'login': pwd.getpwuid(os.geteuid()).pw_name, 'identity_file': str(path),
                     'host_key': ' '.join(path.with_suffix('.pub').read_text().split()[:2]),
                     'python': '/usr/bin/python3'}
        self.config = {'schema': 1, 'workspace_id': WID, 'target_id': TID, 'login': self.host['login'],
                       'state_directory': str(self.target_root), 'uid': os.geteuid(), 'gid': os.getegid()}
        self.launches = []
        self.boot_id = 'old-boot'
        self.loss = None
        self.worker_threads = []
        self.target = self.new_target()
        # Mock only the wire/process boundary. The actual adapter, registry,
        # target ledger, request identity checks and worker execute unchanged.
        self.wire = patch('zog.host_deploy.ssh_transport.subprocess.run', side_effect=self.exchange)
        self.wire.start()
        self.addCleanup(self.wire.stop)
        self.addCleanup(lambda: [t.join(5) for t in self.worker_threads])

    def new_target(self):
        return Target(self.config, machine_id=TID, login=self.host['login'],
                      launch=self.launch, boot_id=lambda: self.boot_id,
                      active=lambda _: True, ready=lambda: None)

    def launch(self, identifier, seconds):
        self.launches.append(identifier)
        actual = self.target
        thread = threading.Thread(target=actual.worker, args=(identifier,))
        thread.start()
        self.worker_threads.append(thread)

    def exchange(self, args, **kwargs):
        self.assertEqual(args[0], '/usr/bin/ssh')
        self.assertIn('StrictHostKeyChecking=yes', args)
        self.assertIn('IdentitiesOnly=yes', args)
        self.assertIn('IdentityAgent=none', args)
        self.assertIn('GlobalKnownHostsFile=/dev/null', args)
        known = next(a.split('=', 1)[1] for a in args if a.startswith('UserKnownHostsFile='))
        self.assertEqual(Path(known).read_text(), 'zog-' + TID + ' ' + self.host['host_key'] + '\n')
        request = json.loads(kwargs['input'])
        if self.loss == 'before' and request['operation'] == 'submit':
            raise OSError('connection lost before reply')
        reply = self.target.dispatch(request)
        if self.loss == 'after' and request['operation'] == 'submit':
            raise OSError('connection lost after target intent')
        if self.loss == 'observe' and request['operation'] == 'inspect':
            raise OSError('connection unavailable')
        return subprocess.CompletedProcess(args, 0, json.dumps(reply).encode(), b'')

    def prepare(self):
        operator.register_ssh(self.registry, self.host)
        operator.enable(self.registry, WID)

    def submit(self, script='printf hello', seconds=5, req=REQ):
        return operator.submit(self.registry, WID, req, script, seconds)

    def status(self, observe=True, req=REQ):
        return operator.command_status(self.registry, WID, req, observe=observe)

    def terminal(self, req=REQ):
        for _ in range(100):
            try:
                record = self.status(req=req)
            except RuntimeError as exc:
                # The existing nonblocking registry lock may briefly be
                # contended (including while the fixture forks its worker).
                # Retry read-only polling, never command submission.
                if str(exc) != 'Another operation holds this workspace lock':
                    raise
                time.sleep(.05)
                continue
            if record['observation'] and record['observation']['Status'] in {'Success', 'Failed', 'TimedOut'}:
                return record
            time.sleep(.05)
        self.fail('target command did not finish')

    def legacy_archive(self):
        source = self.base / 'ssm-source'
        workspace = initialize(source, 'legacy', None, 'us-east-1')
        save(source / 'workspace.json', {**workspace, 'workspace_id': WID})
        host = {'workspace_id': WID, 'account_id': '123456789012',
                'region': 'us-east-1', 'profile': None, 'instance_id': 'i-12345678901234567'}
        save(source / 'host.json', host)
        save(source / 'launch.json', {'instance_id': host['instance_id'], 'account_id': host['account_id']})
        archive = self.base / 'legacy.zip'
        checkpoint.export(source, archive, handoff=True)
        return archive

    def adoption_request(self):
        return {'schema': 1, 'operation_id': 'e' * 32, 'workspace_id': WID,
                'name': 'legacy', 'profile': None, 'region': 'us-east-1',
                'account_id': '123456789012', 'instance_id': 'i-12345678901234567',
                'target_owner': 'host-deploy-gateway', 'missing_original_checkpoint': True,
                'operator_authorization': 'source-test only',
                'saved_state_hashes': {'evidence': 'f' * 64},
                'expected_writer_set': ['fixture'],
                'writer_acknowledgements': [{'writer': 'fixture', 'acknowledgement': 'quiesced',
                                            'quiesced': True}]}

    def test_ssh_first_refuses_legacy_handoff_without_losing_command(self):
        self.prepare()
        self.submit()
        finished = self.terminal()
        registration = self.registry / 'ssh-workspaces' / WID / 'registration.json'
        original = registration.read_bytes()
        archive = self.legacy_archive()
        with self.assertRaisesRegex(RuntimeError, 'SSH .*custody'):
            claim_handoff(self.registry, archive)
        self.assertFalse((self.registry / 'workspaces' / WID).exists())
        self.assertFalse((self.registry / 'ownership' / (WID + '.json')).exists())
        self.assertEqual(registration.read_bytes(), original)
        self.assertEqual(operator.workspaces(self.registry), {'workspaces': [WID]})
        self.assertEqual(self.status(observe=False), finished)
        self.assertEqual(self.submit()['command_id'], finished['command_id'])
        self.assertEqual(len(self.launches), 1)

    @unittest.skipUnless(importlib.util.find_spec('boto3'), 'requires installed SSM dependency')
    def test_ssh_first_refuses_legacy_adoption_without_cloud_or_lost_command(self):
        from zog.host_deploy.gateway import adoption
        self.prepare()
        self.submit()
        result = self.terminal()
        cloud, remote = Mock(), Mock()
        with self.assertRaisesRegex(adoption.AdoptionConflict, 'SSH .*custody'):
            adoption.adopt_workspace(self.registry, self.adoption_request(),
                                     cloud_factory=cloud, host_factory=remote)
        cloud.assert_not_called()
        remote.assert_not_called()
        self.assertFalse((self.registry / 'adoptions' / ('e' * 32 + '.json')).exists())
        self.assertFalse((self.registry / 'workspaces' / WID).exists())
        self.assertEqual(self.status(observe=False), result)
        self.assertEqual(operator.workspaces(self.registry), {'workspaces': [WID]})

    def test_prepared_then_completed_legacy_handoff_refuses_ssh(self):
        archive = self.legacy_archive()
        with patch.object(checkpoint, 'restore', side_effect=SystemExit('interrupted before publication')):
            with self.assertRaises(SystemExit):
                claim_handoff(self.registry, archive)
        owner = self.registry / 'ownership' / (WID + '.json')
        prepared = owner.read_bytes()
        self.assertEqual(json.loads(prepared)['phase'], 'prepared')
        self.assertFalse((self.registry / 'workspaces' / WID).exists())
        probe = Mock()
        with self.assertRaisesRegex(RuntimeError, 'legacy custody'):
            operator.register_ssh(self.registry, self.host, transport_factory=probe)
        probe.assert_not_called()
        self.assertEqual(owner.read_bytes(), prepared)
        self.assertFalse((self.registry / 'ssh-workspaces' / WID).exists())
        claim_handoff(self.registry, archive)
        transport = Mock()
        transport.submit_command.return_value = 'ssm-fixture-command'
        operator.enable(self.registry, WID, transport_factory=lambda _: transport)
        result = operator.submit(self.registry, WID, REQ, 'echo ssm', 5,
                                 transport_factory=lambda _: transport)
        with self.assertRaisesRegex(RuntimeError, 'legacy custody'):
            operator.register_ssh(self.registry, self.host, transport_factory=probe)
        probe.assert_not_called()
        self.assertEqual(operator.command_status(self.registry, WID, REQ), result)
        self.assertEqual(operator.workspaces(self.registry), {'workspaces': [WID]})
        transport.submit_command.assert_called_once()

    @unittest.skipUnless(importlib.util.find_spec('boto3'), 'requires installed SSM dependency')
    def test_prepared_legacy_adoption_reserves_workspace_before_ssh_probe(self):
        from zog.host_deploy.gateway import adoption
        request = self.adoption_request()
        real = adoption.save
        def stop(path, value):
            real(path, value)
            if Path(path).parent.name == 'adoptions' and value.get('phase') == 'prepared':
                raise SystemExit('interrupted after durable adoption preparation')
        with patch.object(adoption, '_inventory', return_value={'fixture': True}), \
                patch.object(adoption, 'save', side_effect=stop):
            with self.assertRaises(SystemExit):
                adoption.adopt_workspace(self.registry, request)
        record = self.registry / 'adoptions' / (request['operation_id'] + '.json')
        before = record.read_bytes()
        self.assertEqual(json.loads(before)['phase'], 'prepared')
        self.assertFalse((self.registry / 'workspaces' / WID).exists())
        self.assertFalse((self.registry / 'ownership' / (WID + '.json')).exists())
        probe = Mock()
        with self.assertRaisesRegex(RuntimeError, 'legacy custody'):
            operator.register_ssh(self.registry, self.host, transport_factory=probe)
        probe.assert_not_called()
        self.assertEqual(record.read_bytes(), before)
        self.assertFalse((self.registry / 'ssh-workspaces' / WID).exists())

    def test_partial_legacy_destination_blocks_registration_before_probe(self):
        target = self.registry / 'workspaces' / WID
        target.parent.mkdir()
        # A dangling canonical destination is still a reservation.
        target.symlink_to(self.base / 'missing-legacy')
        probe = Mock()
        with self.assertRaisesRegex(RuntimeError, 'legacy custody'):
            operator.register_ssh(self.registry, self.host, transport_factory=probe)
        probe.assert_not_called()
        self.assertTrue(target.is_symlink())
        self.assertFalse((self.registry / 'ssh-workspaces' / WID).exists())

    @unittest.skipUnless(importlib.util.find_spec('boto3'), 'requires installed SSM dependency')
    def test_existing_inconsistent_adoption_resume_refuses_before_marker_attempt(self):
        from zog.host_deploy.gateway import adoption
        request = self.adoption_request()
        self.prepare()
        # Construct only a historical conflicting prepared record to prove
        # that a resume cannot dispatch a marker before checking SSH custody.
        # The corrected entry points do not permit creating this combination.
        record_path = self.registry / 'adoptions' / (request['operation_id'] + '.json')
        save(record_path, {
            'schema': 1, 'operation_id': request['operation_id'], 'workspace_id': WID,
            'request_sha256': adoption._digest(request), 'request': request,
            'phase': 'prepared', 'ownership_epoch': request['operation_id']})
        before = record_path.read_bytes()
        cloud, remote = Mock(), Mock()
        with self.assertRaisesRegex(adoption.AdoptionConflict, 'SSH .*custody'):
            adoption.adopt_workspace(self.registry, request, cloud_factory=cloud, host_factory=remote)
        cloud.assert_not_called()
        remote.assert_not_called()
        self.assertEqual(record_path.read_bytes(), before)
        self.assertFalse((self.registry / 'workspaces' / WID).exists())

    def test_partial_canonical_ssh_directory_reserves_workspace(self):
        archive = self.legacy_archive()
        partial = self.registry / 'ssh-workspaces' / WID
        partial.mkdir(parents=True)
        with self.assertRaisesRegex(RuntimeError, 'SSH .*custody'):
            claim_handoff(self.registry, archive)
        self.assertEqual(list(partial.iterdir()), [])
        self.assertFalse((self.registry / 'ownership' / (WID + '.json')).exists())

    def test_registered_target_success_duplicate_and_nonzero(self):
        self.prepare()
        self.assertEqual(operator.workspaces(self.registry), {'workspaces': [WID]})
        self.assertEqual(self.submit()['command_id'], command_id(WID, REQ))
        result = self.terminal()['observation']
        self.assertEqual((result['Status'], result['ResponseCode'], result['StandardOutputContent']),
                         ('Success', 0, 'hello'))
        self.assertEqual(self.submit()['phase'], 'submitted')
        with self.assertRaisesRegex(RuntimeError, 'different submission intent'):
            self.submit('false')
        self.assertEqual(len(self.launches), 1)
        req = 'd' * 32
        self.submit('printf error >&2; exit 7', req=req)
        result = self.terminal(req)['observation']
        self.assertEqual((result['Status'], result['ResponseCode'], result['StandardErrorContent']),
                         ('Failed', 7, 'error'))

    def test_timeout_real_worker(self):
        self.prepare()
        self.submit('sleep 20', seconds=1)
        result = self.terminal()['observation']
        self.assertEqual((result['Status'], result['ResponseCode']), ('TimedOut', 124))

    def test_lost_reply_restart_reconnect_and_no_replay(self):
        self.prepare()
        self.loss = 'after'
        first = self.submit('sleep .2; printf recovered')
        self.assertEqual(first['phase'], 'submission_uncertain')
        self.assertEqual(first['recoverable_command_id'], command_id(WID, REQ))
        self.assertIsNone(first['command_id'])
        # New target object and new controller transport per invocation; only
        # the durable files are retained, not a live SSH session.
        self.target = self.new_target()
        self.loss = 'observe'
        self.assertEqual(self.status()['last_observation_state'], 'observation_error')
        self.assertEqual(self.submit('sleep .2; printf recovered')['phase'], 'submission_uncertain')
        self.loss = None
        record = self.terminal()
        self.assertEqual(record['command_id'], command_id(WID, REQ))
        self.assertEqual(record['observation']['StandardOutputContent'], 'recovered')
        self.assertEqual(len(self.launches), 1)

    def test_absent_target_receipt_does_not_authorize_retry(self):
        self.prepare()
        self.loss = 'before'
        self.assertEqual(self.submit()['phase'], 'submission_uncertain')
        self.loss = None
        record = self.status()
        self.assertEqual((record['phase'], record['last_observation_state']),
                         ('submission_uncertain', 'not_visible'))
        self.assertEqual(self.submit()['phase'], 'submission_uncertain')
        self.assertEqual(self.launches, [])

    def test_target_duplicate_and_previous_boot(self):
        value = payload(intent(WID, REQ, self.host, 'echo never', 5))
        self.target.launch = lambda *args: self.launches.append(args)
        self.target.submit(value)
        self.target.submit(value)
        with self.assertRaisesRegex(ValueError, 'different intent'):
            self.target.submit({**value, 'script': 'false'})
        self.boot_id = 'new-boot'
        result = self.target.inspect({'command_id': command_id(WID, REQ), 'intent_sha256': digest(value)})
        self.assertEqual(result['Status'], 'Interrupted')
        with self.assertRaisesRegex(ValueError, 'no fresh unstarted'):
            self.target.worker(command_id(WID, REQ))
        self.assertEqual(len(self.launches), 1)

    def test_wrong_target_identity_and_duplicate_registry(self):
        with self.assertRaisesRegex(ValueError, 'identity differs'):
            Target(self.config, machine_id='f' * 32)
        self.prepare()
        req = {'operation': 'probe', 'workspace_id': WID, 'target_id': 'f' * 32,
               'login': self.host['login'], 'value': None}
        with self.assertRaisesRegex(ValueError, 'different registered Host'):
            self.target.dispatch(req)
        with self.assertRaisesRegex(RuntimeError, 'already registered'):
            operator.register_ssh(self.registry, {**self.host, 'workspace_id': 'e' * 32})
        with self.assertRaisesRegex(RuntimeError, 'registration differs'):
            operator.register_ssh(self.registry, {**self.host, 'port': 22222})
        self.assertEqual(self.launches, [])

    def test_target_launch_error_persists_and_never_relaunches(self):
        value = payload(intent(WID, REQ, self.host, 'echo uncertain', 5))
        def lose(*args):
            self.launches.append(args)
            raise OSError('systemd reply disappeared')
        self.target.launch = lose
        with self.assertRaises(OSError):
            self.target.submit(value)
        self.target = self.new_target()
        self.target.submit(value)
        self.assertEqual(len(self.launches), 1)
        self.assertEqual(self.target.inspect({'command_id': command_id(WID, REQ),
                                             'intent_sha256': digest(value)})['Status'], 'Unknown')

    def test_output_is_bounded_and_execution_is_not_repeated(self):
        result = execute('head -c 200000 /dev/zero | tr "\\000" x; printf end >&2', 5)
        self.assertEqual(result['Status'], 'Success')
        self.assertEqual(len(result['StandardOutputContent']), 128 * 1024)
        self.assertEqual(result['StatusDetails'], 'output truncated')
        self.assertEqual(result['StandardErrorContent'], 'end')

    def test_binding_and_pin_options_fail_closed(self):
        with self.assertRaisesRegex(ValueError, 'host key'):
            SSHTransport({**self.host, 'host_key': 'ssh-ed25519 AAAA'})
        self.prepare()
        self.submit()
        real = self.target.dispatch
        def wrong(request):
            result = real(request)
            if request['operation'] == 'inspect' and result['value']:
                result['value']['IntentSha256'] = '0' * 64
            return result
        with patch.object(self.target, 'dispatch', side_effect=wrong):
            self.assertEqual(self.status()['last_observation_state'], 'observation_error')
        self.assertIsNone(self.status(observe=False)['observation'])


if __name__ == '__main__':
    unittest.main()
