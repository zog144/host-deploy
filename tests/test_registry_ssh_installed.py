"""Opt-in isolated CI fixture: actual installed CLI, SSH server and systemd.

The fixture is created only by the dedicated source workflow on its disposable
runner. There is no default remote target and no native Host access.
"""
import json
import os
from pathlib import Path
import subprocess
import sys
import time
import unittest
import uuid

from zog.host_deploy.ssh_transport import SSHTransport


@unittest.skipUnless(os.environ.get('ZOG_SSH_SOURCE_FIXTURE'), 'requires isolated SSH/systemd CI fixture')
class InstalledSSH(unittest.TestCase):
    def test_installed_gateway_real_ssh_worker_and_recovery(self):
        root = Path(os.environ['ZOG_SSH_SOURCE_FIXTURE'])
        config_path = root / 'registry.json'
        host = json.loads(config_path.read_text())
        state = root / 'registry'
        state.mkdir(mode=0o700)
        wid = host['workspace_id']
        cli = ['host-deploy-gateway', '--state-directory', str(state)]

        def command(*args, script=None):
            result = subprocess.run([*cli, *args], input=script, text=True, capture_output=True, check=True)
            return json.loads(result.stdout)

        command('registry-register-ssh', str(config_path))
        command('registry-enable', wid)
        self.assertIn(wid, command('registry-workspaces')['workspaces'])

        def observe(req):
            for _ in range(100):
                record = command('registry-command-observe', wid, req)
                if record['observation'] and record['observation']['Status'] in {'Success', 'Failed', 'TimedOut'}:
                    return record
                time.sleep(.2)
            self.fail('installed SSH target did not reach a terminal result')

        for script, seconds, status, code in [
                ('printf installed-ssh', 10, 'Success', 0),
                ('printf failure >&2; exit 9', 10, 'Failed', 9),
                ('sleep 30', 1, 'TimedOut', 124)]:
            req = uuid.uuid4().hex
            initial = command('registry-command-submit', wid, req, '--seconds', str(seconds), script=script)
            self.assertEqual(initial['phase'], 'submitted')
            final = observe(req)
            self.assertEqual((final['observation']['Status'], final['observation']['ResponseCode']), (status, code))
            self.assertEqual(command('registry-command-submit', wid, req, '--seconds', str(seconds),
                                     script=script)['command_id'], initial['command_id'])

        # Actual controller process death after the real SSH request has
        # returned, before its command ID reaches the registry ledger.
        req = uuid.uuid4().hex
        marker = root / 'once'
        script = 'sleep 2; printf x >> ' + str(marker)
        child = '''
import os, sys
from zog.host_deploy.gateway.operator_commands import submit
from zog.host_deploy.ssh_transport import SSHTransport
real = SSHTransport._call
def call(self, operation, value):
    result = real(self, operation, value)
    if operation == 'submit':
        os._exit(73)
    return result
SSHTransport._call = call
submit(sys.argv[1], sys.argv[2], sys.argv[3], sys.argv[4], 10)
'''
        previous = subprocess.run([sys.executable, '-c', child, str(state), wid, req, script])
        self.assertEqual(previous.returncode, 73)
        uncertain = command('registry-command-status', wid, req)
        self.assertEqual(uncertain['phase'], 'submission_uncertain')
        self.assertEqual(command('registry-command-submit', wid, req, '--seconds', '10',
                                 script=script)['phase'], 'submission_uncertain')
        final = observe(req)
        self.assertEqual(final['command_id'], uncertain['recoverable_command_id'])
        self.assertEqual(final['observation']['Status'], 'Success')
        self.assertEqual(marker.read_text(), 'x')
        conflict = subprocess.run([*cli, 'registry-command-submit', wid, req, '--seconds', '10'],
                                  input='false', text=True, capture_output=True)
        self.assertNotEqual(conflict.returncode, 0)

        # Independently generated incorrect pin must fail cryptographic
        # verification, not fall through to trust-on-first-use.
        wrong_key = root / 'wrong-host-key'
        subprocess.run(['/usr/bin/ssh-keygen', '-q', '-t', 'ed25519', '-N', '', '-f', str(wrong_key)], check=True)
        wrong_pin = ' '.join(wrong_key.with_suffix('.pub').read_text().split()[:2])
        with self.assertRaises(RuntimeError):
            SSHTransport({**host, 'host_key': wrong_pin}).probe()
        # Correct cryptographic pin, wrong machine identity, must also refuse.
        with self.assertRaises(RuntimeError):
            SSHTransport({**host, 'target_id': uuid.uuid4().hex}).probe()

        source, staged, received = (str(root / name) for name in ('source', 'staged', 'received'))
        Path(source).write_bytes(b'fixture transfer\x00\xff')
        command('registry-file-transfer', wid, 'upload', source, staged)
        command('registry-file-transfer', wid, 'download', received, staged)
        self.assertEqual(Path(received).read_bytes(), Path(source).read_bytes())


if __name__ == '__main__':
    unittest.main()
