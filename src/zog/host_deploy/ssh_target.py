"""Installed target-side SSH command ledger and finite detached systemd worker.

The selected login is the execution principal. No setuid helper, daemon or
additional sudo permission is installed. The administrator publishes config.
"""
from contextlib import contextmanager
import fcntl
import json
import os
from pathlib import Path
import pwd
import re
import selectors
import signal
import stat
import subprocess
import sys
import time

from .command_records import digest, identity, intent
from .ssh_transport import command_id
from .workspace import save

CONFIG = Path('/etc/zog/host-deploy-ssh.json')
LIMIT = 128 * 1024
MAX_INPUT = 192 * 1024  # JSON-escaped 24 KiB script plus envelope
BOOT = Path('/proc/sys/kernel/random/boot_id')


def boot():
    return BOOT.read_text().strip()


def _private(path):
    info = path.lstat()
    if (path.resolve() != path or not stat.S_ISDIR(info.st_mode)
            or info.st_uid != os.geteuid() or info.st_mode & 0o077):
        raise ValueError('SSH target command state must be canonical, private and login-owned')
    return path


@contextmanager
def locked(root):
    # Only short record transactions hold this lock; no launch or execution
    # does. An observer must not make an already-enqueued worker fail its claim.
    fd = os.open(root / 'workspace.lock', os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)
        yield
    finally:
        os.close(fd)


def configuration():
    info = CONFIG.lstat()
    if (CONFIG.resolve() != CONFIG or not stat.S_ISREG(info.st_mode)
            or info.st_uid != 0 or info.st_mode & 0o022):
        raise ValueError('SSH target registration must be protected by root')
    # The configuration's ancestry must likewise be root-controlled.
    for parent in CONFIG.parents:
        p = parent.stat()
        if p.st_uid != 0 or p.st_mode & 0o022:
            raise ValueError('unsafe SSH target configuration ancestry')
    return json.loads(CONFIG.read_text())


class Target:
    def __init__(self, config, *, machine_id=None, login=None, launch=None, boot_id=boot, active=None, ready=None):
        if not isinstance(config, dict) or set(config) != {
                'schema', 'workspace_id', 'target_id', 'login', 'uid', 'gid', 'state_directory'} or config['schema'] != 1:
            raise ValueError('invalid protected SSH target configuration')
        identity(config['workspace_id'])
        identity(config['target_id'])
        actual = machine_id if machine_id is not None else Path('/etc/machine-id').read_text().strip()
        account = login if login is not None else pwd.getpwuid(os.geteuid()).pw_name
        if (config['target_id'] != actual or config['login'] != account
                or config['uid'] != os.geteuid() or config['gid'] != os.getegid()):
            raise ValueError('protected SSH target or execution login identity differs')
        if (type(config['uid']) is not int or type(config['gid']) is not int
                or not isinstance(config['state_directory'], str)
                or not Path(config['state_directory']).is_absolute()):
            raise ValueError('invalid SSH target state or numeric login identity')
        self.config = config
        self.root = _private(Path(config['state_directory']))
        self.boot = boot_id
        self.launch = launch or self._launch
        self.active = active or self._active
        self.ready = ready or self._ready

    def binding(self):
        return {k: self.config[k] for k in ('workspace_id', 'target_id', 'login')}

    def _path(self, identifier):
        if not isinstance(identifier, str) or not re.fullmatch(r'[0-9a-f]{64}', identifier):
            raise ValueError('invalid SSH command identity')
        return self.root / (identifier + '.json')

    def _read(self, identifier):
        path = self._path(identifier)
        if not os.path.lexists(path):
            return None
        if path.is_symlink() or not path.is_file():
            raise ValueError('unsafe SSH target command record')
        record = json.loads(path.read_text())
        self._validate(record['intent'])
        if (record['command_id'] != identifier or record['intent_sha256'] != digest(record['intent'])
                or command_id(record['intent']['workspace_id'], record['intent']['request_id']) != identifier
                or record['phase'] not in {'launching', 'running', 'finished', 'launch_uncertain'}):
            raise ValueError('SSH target command record differs')
        return record

    def _validate(self, value):
        if not isinstance(value, dict) or set(value) != {
                'schema', 'workspace_id', 'request_id', 'target_id', 'login', 'script', 'seconds'} or value['schema'] != 1:
            raise ValueError('invalid SSH target command intent')
        if any(value[k] != v for k, v in self.binding().items()):
            raise ValueError('SSH target command identity differs')
        intent(value['workspace_id'], value['request_id'], {}, value['script'], value['seconds'])

    def _manager(self, executable):
        # An ordinary login uses its existing persistent user manager (linger).
        return ['/usr/bin/' + executable] + (['--user'] if os.geteuid() else [])

    def _env(self):
        env = os.environ.copy()
        if os.geteuid():
            runtime = '/run/user/' + str(os.geteuid())
            env.update(XDG_RUNTIME_DIR=runtime, DBUS_SESSION_BUS_ADDRESS='unix:path=' + runtime + '/bus')
        return env

    def _ready(self):
        subprocess.run(self._manager('systemctl') + ['show-environment'],
                       check=True, timeout=8, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                       env=self._env())
        if os.geteuid():
            linger = subprocess.check_output(['/usr/bin/loginctl', 'show-user', str(os.geteuid()),
                                              '--property=Linger', '--value'], timeout=8)
            if linger.strip() != b'yes':
                raise RuntimeError('selected login requires an existing persistent user manager')

    def _active(self, identifier):
        try:
            status = subprocess.check_output(self._manager('systemctl') + [
                'show', '--property=ActiveState', '--value', 'host-deploy-ssh-' + identifier + '.service'],
                timeout=5, stderr=subprocess.DEVNULL, env=self._env()).strip()
            return status in {b'active', b'activating', b'reloading', b'deactivating'}
        except (OSError, subprocess.SubprocessError):
            return False

    def _launch(self, identifier, seconds):
        subprocess.run(self._manager('systemd-run') + [
            '--quiet', '--no-block', '--collect', '--unit=host-deploy-ssh-' + identifier,
            '--property=Type=exec', '--property=Restart=no', '--property=KillMode=control-group',
            '--property=TimeoutStopSec=10', '--property=RuntimeMaxSec=' + str(seconds + 30),
            '--working-directory=' + pwd.getpwuid(os.geteuid()).pw_dir,
            sys.executable, '-I', '-B', '-m', 'zog.host_deploy.ssh_target', 'worker', identifier],
            check=True, timeout=20, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL, env=self._env())

    def submit(self, value):
        self._validate(value)
        identifier = command_id(value['workspace_id'], value['request_id'])
        receipt = {'command_id': identifier, 'intent_sha256': digest(value)}
        with locked(self.root):
            record = self._read(identifier)
            if record is not None:
                if record['intent'] != value:
                    raise ValueError('SSH command identity already bound to different intent')
                # Even launching/uncertain records are never launched again.
                return receipt
            self.ready()
            save(self._path(identifier), {**receipt, 'intent': value, 'phase': 'launching',
                                         'boot_id': self.boot(), 'result': None})
        # Persistent intent precedes the single systemd invocation. The worker
        # takes the same lock and can transition launching -> running only once.
        try:
            self.launch(identifier, value['seconds'])
        except Exception:
            with locked(self.root):
                record = self._read(identifier)
                if record['phase'] == 'launching':
                    record['phase'] = 'launch_uncertain'
                    save(self._path(identifier), record)
            raise
        return receipt

    def inspect(self, value):
        if not isinstance(value, dict) or set(value) != {'command_id', 'intent_sha256'}:
            raise ValueError('invalid SSH inspection request')
        with locked(self.root):
            record = self._read(value['command_id'])
            if record is None:
                return None
            if record['intent_sha256'] != value['intent_sha256']:
                raise ValueError('SSH observation intent differs')
        active = self.active(record['command_id']) if record['phase'] in {'launching', 'running'} else False
        with locked(self.root):
            record = self._read(value['command_id'])
            if record is None or record['intent_sha256'] != value['intent_sha256']:
                raise ValueError('SSH observation record changed')
            status = {'launching': 'Pending', 'running': 'InProgress',
                      'launch_uncertain': 'Unknown', 'finished': 'Unknown'}[record['phase']]
            if record['phase'] != 'finished':
                if record['boot_id'] != self.boot():
                    status = 'Interrupted'
                elif not active:
                    status = 'Unknown'
            response = {'CommandId': record['command_id'], 'TargetId': self.config['target_id'],
                        'IntentSha256': record['intent_sha256'], 'Status': status}
            if record['phase'] == 'finished':
                response.update(record['result'])
            return response

    def worker(self, identifier):
        with locked(self.root):
            record = self._read(identifier)
            if record is None or record['phase'] not in {'launching', 'launch_uncertain'} or record['boot_id'] != self.boot():
                raise ValueError('SSH worker has no fresh unstarted intent')
            record['phase'] = 'running'
            save(self._path(identifier), record)
        result = execute(record['intent']['script'], record['intent']['seconds'])
        with locked(self.root):
            current = self._read(identifier)
            if current != record:
                raise ValueError('SSH worker intent changed')
            record['phase'] = 'finished'
            record['result'] = result
            save(self._path(identifier), record)

    def dispatch(self, request):
        if not isinstance(request, dict) or set(request) != {
                'operation', 'workspace_id', 'target_id', 'login', 'value'} or any(
                request[k] != v for k, v in self.binding().items()):
            raise ValueError('SSH request targets a different registered Host or login')
        op = request['operation']
        if op == 'probe' and request['value'] is None:
            self.ready()
            value = {'schema': 1, 'ready': True}
        elif op == 'submit':
            value = self.submit(request['value'])
        elif op == 'inspect':
            value = self.inspect(request['value'])
        else:
            raise ValueError('unknown SSH target operation')
        return {**self.binding(), 'value': value}


def execute(script, seconds):
    # Drain both streams continuously, retaining only bounded prefixes.
    # systemd's control-group kill also covers descendants outside this group.
    process = subprocess.Popen(['/bin/bash', '-c', script], stdin=subprocess.DEVNULL,
                               stdout=subprocess.PIPE, stderr=subprocess.PIPE, start_new_session=True)
    output = [bytearray(), bytearray()]
    truncated = [False, False]
    deadline = time.monotonic() + seconds
    timed_out = False
    with selectors.DefaultSelector() as streams:
        for index, stream in enumerate((process.stdout, process.stderr)):
            streams.register(stream, selectors.EVENT_READ, index)
        while streams.get_map() or process.poll() is None:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                timed_out = True
                break
            for key, _ in streams.select(min(.1, remaining)):
                data = os.read(key.fd, 65536)
                if not data:
                    streams.unregister(key.fileobj)
                    continue
                index = key.data
                room = LIMIT - len(output[index])
                output[index].extend(data[:room])
                truncated[index] |= len(data) > room
        if timed_out:
            try:
                os.killpg(process.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
    process.stdout.close()
    process.stderr.close()
    process.wait()
    def decode(index):
        # Invalid UTF-8 may expand when replaced; bound the encoded result too.
        value = bytes(output[index]).decode('utf-8', errors='replace')
        return value.encode()[:LIMIT].decode('utf-8', errors='ignore')
    return {'Status': 'TimedOut' if timed_out else ('Success' if process.returncode == 0 else 'Failed'),
            'ResponseCode': 124 if timed_out else process.returncode,
            'StandardOutputContent': decode(0), 'StandardErrorContent': decode(1),
            'StatusDetails': 'output truncated' if any(truncated) else ''}


def main():
    target = Target(configuration())
    if len(sys.argv) == 3 and sys.argv[1] == 'worker':
        target.worker(sys.argv[2])
    elif len(sys.argv) == 1:
        data = sys.stdin.buffer.read(MAX_INPUT + 1)
        if len(data) > MAX_INPUT:
            raise ValueError('SSH target request exceeds input limit')
        print(json.dumps(target.dispatch(json.loads(data)), sort_keys=True))
    else:
        raise ValueError('invalid SSH target invocation')


if __name__ == '__main__':
    main()
