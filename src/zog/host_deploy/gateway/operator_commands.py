"""Server-local operator CLI. No webhook, queue or compiler RPC admission."""
from contextlib import contextmanager
import json
import os
import re
from pathlib import Path
import stat
import sys
from typing import Protocol

from ..command_records import (MAX_SCRIPT_BYTES, command_identity, digest, identity,
                               intent, observation, validate_command, validate_run)
from ..workspace import load, locked, save
from .ledger import owned_workspace, utc_now, _handoff_ownership_lock, legacy_workspace_reserved
from ..ssh_transport import SSHTransport, command_id as ssh_command_id, validate_host


class CommandTransport(Protocol):
    """Submission must be single-attempt; observation must never submit."""
    def submit_command(self, script: str, seconds: int) -> str: ...
    def inspect_command(self, identifier: str) -> dict | None: ...


def ssm_transport(host):
    from ..runner import Host
    return Host(host)


def selected_transport(host):
    return SSHTransport(host) if host.get('transport') == 'ssh' else ssm_transport(host)


def _transport(factory, host, value=None):
    transport = factory(host)
    if host.get('transport') == 'ssh' and value is not None:
        transport.bind(value)
    return transport


def _private_root(root):
    root = Path(root).absolute()
    if root.resolve() != root or not root.is_dir():
        raise RuntimeError('existing canonical gateway state directory required')
    info = root.stat()
    if info.st_uid != os.geteuid() or stat.S_IMODE(info.st_mode) & 0o077:
        raise RuntimeError('gateway state must belong to the server operator and be private')
    return root


def _read(path):
    if path.is_symlink() or not path.is_file():
        raise RuntimeError('required server record missing or unsafe')
    return json.loads(path.read_text())


def register_ssh(root, host, *, transport_factory=selected_transport):
    root = _private_root(root)
    validate_host(host)
    wid = host['workspace_id']
    # Registration is explicit (never a missing-workspace fallback). The
    # operator supplies an existing target's exact independently obtained pin.
    with _handoff_ownership_lock(root):
        if legacy_workspace_reserved(root, wid):
            raise RuntimeError('workspace identity already belongs to legacy custody')
        directory = _directory(root, 'ssh-workspaces')
        target = directory / wid
        for other in directory.glob('*/registration.json'):
            previous = _read(other)
            if other.parent != target and (previous['target_id'] == host['target_id']
                    or (previous['endpoint'], previous['port']) == (host['endpoint'], host['port'])
                    or previous['host_key'] == host['host_key']):
                raise RuntimeError('SSH target identity, endpoint or host key already registered')
        if target.exists() or target.is_symlink():
            if target.resolve() != target or _read(target / 'registration.json') != host:
                raise RuntimeError('SSH workspace registration differs or is incomplete')
        else:
            # Verify identity before publishing. Atomic directory rename makes
            # a crash before publication leave only an unselected staging dir.
            import tempfile
            transport_factory(host).probe()
            with tempfile.TemporaryDirectory(prefix='.register-', dir=directory) as staging:
                staged = Path(staging) / 'record'
                staged.mkdir(mode=0o700)
                save(staged / 'registration.json', host)
                save(staged / 'workspace.json', {'schema': 1, 'workspace_id': wid,
                                                'name': 'ssh-' + wid, 'profile': None, 'region': None})
                os.rename(staged, target)
                fd = os.open(directory, os.O_DIRECTORY)
                try:
                    os.fsync(fd)
                finally:
                    os.close(fd)
        return {'workspace_id': wid, 'target_id': host['target_id'], 'transport': 'ssh', 'registered': True}


@contextmanager
def _selected(root, workspace_id, *, enabled=True):
    root = _private_root(root)
    workspace_id = identity(workspace_id)
    ssh_path = root / 'ssh-workspaces' / workspace_id
    if ssh_path.exists() or ssh_path.is_symlink():
        if (ssh_path.resolve() != ssh_path or not ssh_path.is_dir()
                or legacy_workspace_reserved(root, workspace_id)):
            raise RuntimeError('ambiguous or unsafe SSH workspace custody')
        with locked(ssh_path) as path:
            host = validate_host(_read(path / 'registration.json'))
            if host['workspace_id'] != workspace_id or load(path)['workspace_id'] != workspace_id:
                raise RuntimeError('SSH workspace registration identity differs')
            selection = {'schema': 1, 'workspace_id': workspace_id, 'host': host,
                         'ownership_sha256': digest(host), 'transport': 'ssh'}
            selection_path = path / 'operator-selection.json'
            if selection_path.exists() or selection_path.is_symlink():
                if _read(selection_path) != selection:
                    raise RuntimeError('operator selection differs from retained custody')
            elif enabled:
                raise RuntimeError('workspace has not been explicitly enabled for operator commands')
            yield path, host, selection
        return
    directory = owned_workspace(root, workspace_id)
    if directory is None:
        raise RuntimeError('workspace not owned by this gateway; no host will be created')
    if directory.resolve() != directory.absolute():
        raise RuntimeError('unsafe workspace path')
    with locked(directory) as path:
        if owned_workspace(root, workspace_id) != directory:
            raise RuntimeError('workspace ownership changed')
        workspace = load(path)
        host = _read(path / 'host.json')
        owner = _read(root / 'ownership' / (workspace_id + '.json'))
        if (owner.get('schema') not in {1, 2} or owner.get('phase') != 'owned'
                or owner.get('owner') != 'host-deploy-gateway'
                or owner.get('workspace_id') != workspace_id
                or any(host.get(k) != workspace[k] for k in ('workspace_id', 'profile', 'region'))
                or not host.get('instance_id') or not host.get('account_id')):
            raise RuntimeError('server workspace or ownership identity differs')
        if owner['schema'] == 2 and (
                not host.get('ownership_epoch')
                or owner.get('ownership_epoch') != host['ownership_epoch']
                or owner.get('adoption_operation_id') != host.get('adoption_operation_id')):
            raise RuntimeError('adopted workspace ownership epoch differs')
        # An explicit selection binds this gateway custody, not merely a host name.
        selection = {'schema': 1, 'workspace_id': workspace_id, 'host': host,
                     'ownership_sha256': digest(owner), 'transport': 'ssm'}
        selection_path = path / 'operator-selection.json'
        if selection_path.exists() or selection_path.is_symlink():
            if _read(selection_path) != selection:
                raise RuntimeError('operator selection differs from retained custody')
        elif enabled:
            raise RuntimeError('workspace has not been explicitly enabled for operator commands')
        yield path, host, selection


def enable(root, workspace_id, *, transport_factory=selected_transport):
    with _selected(root, workspace_id, enabled=False) as (path, host, selection):
        # Reuse the existing account, instance and workspace-tag ownership checks.
        transport = transport_factory(host)
        if selection['transport'] == 'ssh':
            transport.probe()
        save(path / 'operator-selection.json', selection)
        return {'workspace_id': workspace_id,
                **({'target_id': host['target_id']} if selection['transport'] == 'ssh'
                   else {'instance_id': host['instance_id']}),
                'transport': selection['transport'], 'enabled': True}


def _directory(path, folder):
    target = path / folder
    if target.is_symlink():
        raise RuntimeError('unsafe record directory')
    if not target.exists():
        target.mkdir(mode=0o700)
        fd = os.open(path, os.O_DIRECTORY)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)
    if not target.is_dir():
        raise RuntimeError('unsafe record directory')
    return target


def _record_path(path, request_id):
    return _directory(path, 'commands') / (identity(request_id) + '.json')


def _settle(path, record):
    # Acquiring the exclusive workspace lock proves the previous submitter no
    # longer holds it. Its SSM request may nevertheless have reached AWS.
    if record['phase'] == 'submitting':
        record['phase'] = 'submission_uncertain'
        save(path, record)
    return record


def _public(record):
    return {'workspace_id': record['intent']['workspace_id'],
            'request_id': record['intent']['request_id'],
            'transport': record['intent']['transport'],
            'seconds': record['intent']['seconds'],
            **({'recoverable_command_id': ssh_command_id(record['intent']['workspace_id'],
                                                          record['intent']['request_id'])}
               if record['intent']['transport'] == 'ssh' else {}),
            **{k: v for k, v in record.items() if k not in {'schema', 'intent'}}}


def submit(root, workspace_id, request_id, script, seconds=120, *,
           transport_factory=selected_transport):
    with _selected(root, workspace_id) as (path, host, _):
        value = intent(workspace_id, request_id, host, script, seconds)
        target = _record_path(path, request_id)
        if target.exists() or target.is_symlink():
            record = validate_command(_read(target), workspace_id, host, request_id)
            if record['intent'] != value:
                raise RuntimeError('request identifier already bound to different submission intent')
            _settle(target, record)
            if record['phase'] != 'prepared':
                return _public(record)
        else:
            record = {'schema': 1, 'intent': value, 'intent_sha256': digest(value),
                      'phase': 'prepared', 'command_id': None, 'created_at': utc_now(),
                      'attempted_at': None, 'submitted_at': None, 'observation': None,
                      'last_observation_state': None, 'observed_at': None}
            save(target, record)
        # Construction is read-only; it can fail without risking a duplicate.
        transport = _transport(transport_factory, host, value)
        record['phase'] = 'submitting'
        record['attempted_at'] = utc_now()
        save(target, record)
        try:
            identifier = command_identity(transport.submit_command(script, seconds))
            if value['transport'] == 'ssh' and identifier != ssh_command_id(workspace_id, request_id):
                raise ValueError('SSH submission identifier differs')
        except Exception:
            # Even a transport exception can mean AWS accepted the request.
            record['phase'] = 'submission_uncertain'
            save(target, record)
            return _public(record)
        # If interrupted before this save, reconciliation remains uncertain.
        record['command_id'] = identifier
        record['phase'] = 'submitted'
        record['submitted_at'] = utc_now()
        save(target, record)
        return _public(record)


def command_status(root, workspace_id, request_id, *, observe=False,
                   transport_factory=selected_transport):
    with _selected(root, workspace_id) as (path, host, _):
        target = _record_path(path, request_id)
        record = _settle(target, validate_command(_read(target), workspace_id, host, request_id))
        ssh = record['intent']['transport'] == 'ssh'
        if observe and (record['phase'] == 'submitted' or (ssh and record['phase'] == 'submission_uncertain')):
            identifier = (ssh_command_id(workspace_id, request_id) if ssh else record['command_id'])
            # Preserve legacy SSM preflight exception behavior. SSH recovery
            # also records a reconnect/preflight failure as observation_error.
            transport = None if ssh else transport_factory(host)
            try:
                if ssh:
                    transport = _transport(transport_factory, host, record['intent'])
                value = transport.inspect_command(identifier)
                if value is None:
                    record['last_observation_state'] = 'not_visible'
                else:
                    observed = observation(value, identifier, host, record['intent'])
                    # SSH's deterministic ID can reconcile a lost acknowledgement
                    # by reading the exact durable target intent, never sending again.
                    if record['phase'] == 'submission_uncertain':
                        record['command_id'] = identifier
                        record['phase'] = 'submitted'
                        record['submitted_at'] = utc_now()
                    record['observation'] = observed
                    record['last_observation_state'] = 'observed'
            except Exception:
                record['last_observation_state'] = 'observation_error'
            record['observed_at'] = utc_now()
            save(target, record)
        return _public(record)


def workspace_status(root, workspace_id):
    with _selected(root, workspace_id, enabled=False) as (path, host, _):
        commands = []
        for item in sorted(_directory(path, 'commands').glob('*.json')):
            record = validate_command(_read(item), workspace_id, host, item.stem)
            commands.append({k: v for k, v in _public(_settle(item, record)).items()
                             if k != 'observation'})
        return {'workspace_id': workspace_id, 'name': load(path)['name'],
                **({'target_id': host['target_id'], 'endpoint': host['endpoint'],
                    'port': host['port'], 'login': host['login']} if host.get('transport') == 'ssh'
                   else {'instance_id': host['instance_id'], 'account_id': host['account_id'],
                         'region': host['region']}),
                'transport': host.get('transport', 'ssm'),
                'enabled': (path / 'operator-selection.json').exists(),
                'commands': commands,
                'jobs': sorted(p.stem for p in (path / 'jobs').glob('*.json')),
                'runs': sorted(p.stem for p in (path / 'runs').glob('*.json'))}


def workspaces(root):
    root = _private_root(root)
    legacy = {p.name for p in (root / 'workspaces').glob('*')
              if p.is_dir() and not p.is_symlink() and re.fullmatch(r'[0-9a-f]{32}', p.name)
              and owned_workspace(root, p.name) is not None}
    ssh = {p.name for p in (root / 'ssh-workspaces').glob('*')
           if p.is_dir() and not p.is_symlink() and re.fullmatch(r'[0-9a-f]{32}', p.name)
           and (p / 'registration.json').is_file()}
    if legacy & ssh or any(legacy_workspace_reserved(root, wid) for wid in ssh):
        raise RuntimeError('ambiguous SSH and SSM workspace identity')
    return {'workspaces': sorted(legacy | ssh)}


def transfer(root, workspace_id, direction, local, remote):
    with _selected(root, workspace_id) as (_, host, selection):
        if selection['transport'] != 'ssh':
            raise ValueError('registry file transfer requires selected SSH workspace')
        SSHTransport(host).transfer(direction, local, remote)
        return {'workspace_id': workspace_id, 'direction': direction, 'transferred': True}


def run_status(root, workspace_id, run_id):
    with _selected(root, workspace_id, enabled=False) as (path, host, _):
        return validate_run(_read(path / 'runs' / (identity(run_id) + '.json')), host, run_id)


def run_observe(root, workspace_id, run_id, command_id, *, transport_factory=selected_transport):
    with _selected(root, workspace_id) as (path, host, _):
        run = validate_run(_read(path / 'runs' / (identity(run_id) + '.json')), host, run_id)
        if command_id not in run['command_ids'] + run.get('recovery_command_ids', []):
            raise RuntimeError('command identity is not retained in the migrated run')
        value = transport_factory(host).inspect_command(command_id)
        return {'command_id': command_id, 'observation':
                observation(value, command_id, host) if value is not None else None}


def add_commands(commands):
    commands.add_parser('registry-workspaces')
    register = commands.add_parser('registry-register-ssh')
    register.add_argument('configuration')
    copy = commands.add_parser('registry-file-transfer')
    copy.add_argument('workspace_id')
    copy.add_argument('direction', choices=('upload', 'download'))
    copy.add_argument('local')
    copy.add_argument('remote')
    for name in ('registry-enable', 'registry-status', 'registry-command-submit',
                 'registry-command-status', 'registry-command-observe',
                 'registry-run-status', 'registry-run-command-observe'):
        parser = commands.add_parser(name)
        parser.add_argument('workspace_id')
        if name.startswith('registry-command-'):
            parser.add_argument('request_id')
        if name == 'registry-command-submit':
            parser.add_argument('--seconds', type=int, default=120)
        if name.startswith('registry-run-'):
            parser.add_argument('run_id')
        if name == 'registry-run-command-observe':
            parser.add_argument('command_id')


def dispatch_cli(args, root):
    if not args.command.startswith('registry-'):
        return False
    if args.command == 'registry-workspaces':
        value = workspaces(root)
    elif args.command == 'registry-register-ssh':
        value = register_ssh(root, _read(Path(args.configuration)))
    elif args.command == 'registry-file-transfer':
        value = transfer(root, args.workspace_id, args.direction, args.local, args.remote)
    elif args.command == 'registry-enable':
        value = enable(root, args.workspace_id)
    elif args.command == 'registry-status':
        value = workspace_status(root, args.workspace_id)
    elif args.command == 'registry-command-submit':
        data = sys.stdin.buffer.read(MAX_SCRIPT_BYTES + 1)
        if len(data) > MAX_SCRIPT_BYTES:
            raise ValueError('command script exceeds input limit')
        value = submit(root, args.workspace_id, args.request_id, data.decode('utf-8'), args.seconds)
    elif args.command in {'registry-command-status', 'registry-command-observe'}:
        value = command_status(root, args.workspace_id, args.request_id,
                               observe=args.command == 'registry-command-observe')
    elif args.command == 'registry-run-status':
        value = run_status(root, args.workspace_id, args.run_id)
    elif args.command == 'registry-run-command-observe':
        value = run_observe(root, args.workspace_id, args.run_id, args.command_id)
    else:
        raise ValueError('unknown registry operator operation')
    print(json.dumps(value, sort_keys=True))
    return True
