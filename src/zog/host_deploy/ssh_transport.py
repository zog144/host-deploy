"""Exact-pinned OpenSSH transport for centrally registered operator targets."""
import base64
from contextlib import contextmanager
import json
import os
from pathlib import Path
import re
import shlex
import stat
import subprocess
import tempfile

from .command_records import digest, identity

MAX_REPLY = 2 * 1024 * 1024


def validate_host(host):
    if not isinstance(host, dict) or set(host) != {
            'transport', 'workspace_id', 'target_id', 'endpoint', 'port',
            'login', 'identity_file', 'host_key', 'python'} or host['transport'] != 'ssh':
        raise ValueError('invalid SSH target registration')
    identity(host['workspace_id'])
    identity(host['target_id'])
    if not isinstance(host['endpoint'], str) or not re.fullmatch(
            r'[A-Za-z0-9][A-Za-z0-9.:-]{0,252}', host['endpoint']):
        raise ValueError('invalid SSH endpoint')
    if type(host['port']) is not int or not 1 <= host['port'] <= 65535:
        raise ValueError('invalid SSH port')
    if not isinstance(host['login'], str) or not re.fullmatch(r'[a-zA-Z_][a-zA-Z0-9_-]{0,63}', host['login']):
        raise ValueError('invalid SSH login')
    for field in ('identity_file', 'python'):
        value = host[field]
        if (not isinstance(value, str) or not re.fullmatch(r'/[A-Za-z0-9_./+-]+', value)
                or str(Path(value)) != value or '..' in Path(value).parts):
            raise ValueError('invalid absolute SSH configuration path')
    key = host['host_key']
    if not isinstance(key, str) or not re.fullmatch(r'ssh-ed25519 [A-Za-z0-9+/]+={0,2}', key):
        raise ValueError('expected exact Ed25519 SSH public host key')
    blob = base64.b64decode(key.split()[1], validate=True)
    if len(blob) != 51 or blob[:19] != b'\x00\x00\x00\x0bssh-ed25519\x00\x00\x00 ':
        raise ValueError('invalid Ed25519 SSH host key encoding')
    return host


def command_id(workspace_id, request_id):
    return digest({'workspace_id': identity(workspace_id), 'request_id': identity(request_id)})


def payload(intent):
    return {'schema': 1, 'workspace_id': intent['workspace_id'],
            'request_id': intent['request_id'], 'target_id': intent['host']['target_id'],
            'login': intent['host']['login'], 'script': intent['script'], 'seconds': intent['seconds']}


class SSHTransport:
    def __init__(self, host):
        self.host = validate_host(host)
        key = Path(host['identity_file'])
        info = key.lstat()
        if (key.resolve() != key or not stat.S_ISREG(info.st_mode)
                or info.st_uid != os.geteuid() or info.st_mode & 0o077):
            raise ValueError('SSH identity file must be canonical, private and operator-owned')
        self.intent = None

    def bind(self, intent):
        if intent['host'] != self.host:
            raise ValueError('SSH transport intent target differs')
        self.intent = payload(intent)
        return self

    @contextmanager
    def connection(self):
        # A fresh, sole trusted known_hosts entry; no ambient SSH config,
        # authentication agent, ProxyCommand, host-key update or multiplexing.
        with tempfile.TemporaryDirectory(prefix='host-deploy-ssh-') as private:
            known = Path(private) / 'known_hosts'
            alias = 'zog-' + self.host['target_id']
            known.write_text(alias + ' ' + self.host['host_key'] + '\n')
            known.chmod(0o600)
            options = ['-F', '/dev/null', '-i', self.host['identity_file']]
            for name, value in {
                'BatchMode': 'yes', 'IdentitiesOnly': 'yes', 'IdentityAgent': 'none',
                'StrictHostKeyChecking': 'yes', 'UserKnownHostsFile': str(known),
                'GlobalKnownHostsFile': '/dev/null', 'HostKeyAlias': alias,
                'HostKeyAlgorithms': 'ssh-ed25519', 'UpdateHostKeys': 'no',
                'CheckHostIP': 'no', 'ConnectTimeout': '10', 'ConnectionAttempts': '1',
                'ServerAliveInterval': '5', 'ServerAliveCountMax': '2',
                'ControlMaster': 'no', 'ControlPath': 'none', 'ForwardAgent': 'no',
                'ForwardX11': 'no', 'ClearAllForwardings': 'yes',
                'PreferredAuthentications': 'publickey', 'PasswordAuthentication': 'no',
                'KbdInteractiveAuthentication': 'no', 'RequestTTY': 'no',
                'Port': str(self.host['port']), 'User': self.host['login'],
            }.items():
                options += ['-o', name + '=' + value]
            yield options

    def _call(self, operation, value):
        request = {'operation': operation, 'workspace_id': self.host['workspace_id'],
                   'target_id': self.host['target_id'], 'login': self.host['login'], 'value': value}
        remote = shlex.join([self.host['python'], '-I', '-B', '-m', 'zog.host_deploy.ssh_target'])
        with self.connection() as options:
            # One invocation only. A nonzero exit or lost reply is not proof
            # that the target did not accept the command.
            result = subprocess.run(['/usr/bin/ssh', *options, '--', self.host['endpoint'], remote],
                                    input=json.dumps(request).encode(), capture_output=True, timeout=40)
        if result.returncode or len(result.stdout) > MAX_REPLY:
            raise RuntimeError('SSH target operation failed or response exceeded limit')
        reply = json.loads(result.stdout)
        if not isinstance(reply, dict) or set(reply) != {'workspace_id', 'target_id', 'login', 'value'} or any(
                reply[key] != request[key] for key in ('workspace_id', 'target_id', 'login')):
            raise ValueError('SSH target response identity differs')
        return reply['value']

    def probe(self):
        if self._call('probe', None) != {'schema': 1, 'ready': True}:
            raise RuntimeError('SSH target readiness differs')

    def submit_command(self, script, seconds):
        if self.intent is None or self.intent['script'] != script or self.intent['seconds'] != seconds:
            raise ValueError('SSH submission requires the bound durable intent')
        identifier = command_id(self.intent['workspace_id'], self.intent['request_id'])
        if self._call('submit', self.intent) != {'command_id': identifier, 'intent_sha256': digest(self.intent)}:
            raise ValueError('SSH submission receipt differs')
        return identifier

    def inspect_command(self, identifier):
        if self.intent is None or identifier != command_id(self.intent['workspace_id'], self.intent['request_id']):
            raise ValueError('SSH inspection requires the exact bound command')
        return self._call('inspect', {'command_id': identifier, 'intent_sha256': digest(self.intent)})

    def transfer(self, direction, local, remote):
        """Explicit SFTP staging only; no automatic retry, promotion or deletion."""
        if direction not in {'upload', 'download'}:
            raise ValueError('invalid transfer direction')
        # Restrict batch syntax, glob characters and path traversal. The caller
        # selects fresh staging paths; SFTP is not a custody/metadata verifier.
        for item in (local, remote):
            if (not isinstance(item, str) or not re.fullmatch(r'/[A-Za-z0-9_./+-]+', item)
                    or str(Path(item)) != item or '..' in Path(item).parts):
                raise ValueError('transfer requires explicit canonical absolute staging paths')
        self.probe()
        if direction == 'download' and os.path.lexists(local):
            raise ValueError('download staging path already exists')
        batch = ('put ' + local + ' ' + remote if direction == 'upload'
                 else 'get ' + remote + ' ' + local) + '\n'
        with self.connection() as options:
            subprocess.run(['/usr/bin/sftp', '-b', '-', *options, '--', self.host['endpoint']],
                           input=batch.encode(), stdout=subprocess.DEVNULL, check=True)
