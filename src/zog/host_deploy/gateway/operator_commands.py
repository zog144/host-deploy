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
from .ledger import owned_workspace, utc_now


class CommandTransport(Protocol):
    """Submission must be single-attempt; observation must never submit."""
    def submit_command(self, script: str, seconds: int) -> str: ...
    def inspect_command(self, identifier: str) -> dict | None: ...


def ssm_transport(host):
    from ..runner import Host
    return Host(host)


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


@contextmanager
def _selected(root, workspace_id, *, enabled=True):
    root = _private_root(root)
    workspace_id = identity(workspace_id)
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


def enable(root, workspace_id, *, transport_factory=ssm_transport):
    with _selected(root, workspace_id, enabled=False) as (path, host, selection):
        # Reuse the existing account, instance and workspace-tag ownership checks.
        transport_factory(host)
        save(path / 'operator-selection.json', selection)
        return {'workspace_id': workspace_id, 'instance_id': host['instance_id'],
                'transport': 'ssm', 'enabled': True}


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
            **{k: v for k, v in record.items() if k not in {'schema', 'intent'}}}


def submit(root, workspace_id, request_id, script, seconds=120, *,
           transport_factory=ssm_transport):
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
        transport = transport_factory(host)
        record['phase'] = 'submitting'
        record['attempted_at'] = utc_now()
        save(target, record)
        try:
            identifier = command_identity(transport.submit_command(script, seconds))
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
                   transport_factory=ssm_transport):
    with _selected(root, workspace_id) as (path, host, _):
        target = _record_path(path, request_id)
        record = _settle(target, validate_command(_read(target), workspace_id, host, request_id))
        if observe and record['phase'] == 'submitted':
            transport = transport_factory(host)
            try:
                value = transport.inspect_command(record['command_id'])
                if value is None:
                    record['last_observation_state'] = 'not_visible'
                else:
                    record['observation'] = observation(value, record['command_id'], host)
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
                'instance_id': host['instance_id'], 'account_id': host['account_id'],
                'region': host['region'], 'transport': 'ssm',
                'enabled': (path / 'operator-selection.json').exists(),
                'commands': commands,
                'jobs': sorted(p.stem for p in (path / 'jobs').glob('*.json')),
                'runs': sorted(p.stem for p in (path / 'runs').glob('*.json'))}


def workspaces(root):
    root = _private_root(root)
    return {'workspaces': sorted(p.name for p in (root / 'workspaces').iterdir()
                                 if p.is_dir() and not p.is_symlink()
                                 and re.fullmatch(r'[0-9a-f]{32}', p.name)
                                 and owned_workspace(root, p.name) is not None)} if (
                                     root / 'workspaces').exists() else {'workspaces': []}


def run_status(root, workspace_id, run_id):
    with _selected(root, workspace_id, enabled=False) as (path, host, _):
        return validate_run(_read(path / 'runs' / (identity(run_id) + '.json')), host, run_id)


def run_observe(root, workspace_id, run_id, command_id, *, transport_factory=ssm_transport):
    with _selected(root, workspace_id) as (path, host, _):
        run = validate_run(_read(path / 'runs' / (identity(run_id) + '.json')), host, run_id)
        if command_id not in run['command_ids'] + run.get('recovery_command_ids', []):
            raise RuntimeError('command identity is not retained in the migrated run')
        value = transport_factory(host).inspect_command(command_id)
        return {'command_id': command_id, 'observation':
                observation(value, command_id, host) if value is not None else None}


def add_commands(commands):
    commands.add_parser('registry-workspaces')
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
