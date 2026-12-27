"""On-disk records shared by the registry operator and portable checkpoint paths."""
import hashlib
import json
import re

MAX_SCRIPT_BYTES = 24 * 1024
MAX_SECONDS = 86400


def identity(value):
    if not isinstance(value, str) or not re.fullmatch(r'[0-9a-f]{32}', value):
        raise ValueError('expected canonical 32-digit identifier')
    return value


def command_identity(value):
    if not isinstance(value, str) or not re.fullmatch(r'[A-Za-z0-9_-]{1,128}', value):
        raise ValueError('invalid transport command identifier')
    return value


def intent(workspace_id, request_id, host, script, seconds):
    if (not isinstance(script, str) or not script.strip() or '\x00' in script
            or len(script.encode('utf-8')) > MAX_SCRIPT_BYTES):
        raise ValueError('invalid or oversized command script')
    if type(seconds) is not int or not 1 <= seconds <= MAX_SECONDS:
        raise ValueError('invalid command execution timeout')
    return {'workspace_id': identity(workspace_id), 'request_id': identity(request_id),
            'host': host, 'transport': ('ssh' if host.get('transport') == 'ssh' else 'ssm'), 'script': script, 'seconds': seconds}


def digest(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(',', ':'),
                                    ensure_ascii=True).encode()).hexdigest()


def validate_command(record, workspace_id, host, request_id):
    if not isinstance(record, dict) or set(record) != {
            'schema', 'intent', 'intent_sha256', 'phase', 'command_id',
            'created_at', 'attempted_at', 'submitted_at', 'observation',
            'last_observation_state', 'observed_at'} or record['schema'] != 1:
        raise ValueError('invalid operator command record')
    value = record['intent']
    if (value != intent(workspace_id, request_id, host, value['script'], value['seconds'])
            or record['intent_sha256'] != digest(value)):
        raise ValueError('operator command intent or host identity differs')
    phase = record['phase']
    if phase not in {'prepared', 'submitting', 'submission_uncertain', 'submitted'}:
        raise ValueError('invalid operator command phase')
    ssh = value['transport'] == 'ssh'
    if ssh:
        from .ssh_transport import command_id, validate_host
        validate_host(host)
    if phase == 'submitted':
        command_identity(record['command_id'])
        if ssh and record['command_id'] != command_id(workspace_id, request_id):
            raise ValueError('SSH retained command identity differs')
        if not record['submitted_at']:
            raise ValueError('missing submission timestamp')
    elif record['command_id'] is not None or record['submitted_at'] is not None:
        raise ValueError('unexpected command identity before submission')
    if (phase == 'prepared') != (record['attempted_at'] is None):
        raise ValueError('invalid submission attempt timestamp')
    if phase != 'submitted' and (record['observation'] is not None
            or (record['last_observation_state'] is not None
                and not (ssh and phase == 'submission_uncertain'
                         and record['last_observation_state'] in {'not_visible', 'observation_error'}))):
        raise ValueError('observation without submitted command')
    if record['last_observation_state'] not in {None, 'observed', 'not_visible', 'observation_error'}:
        raise ValueError('invalid observation state')
    if record['observation'] is not None:
        if observation(record['observation'], record['command_id'], host, value) != record['observation']:
            raise ValueError('invalid retained invocation')
    return record


def observation(value, command_id, host, command_intent=None):
    if host.get('transport') == 'ssh':
        from .ssh_transport import payload
        if (command_intent is None or not isinstance(value, dict)
                or value.get('CommandId') != command_id
                or value.get('TargetId') != host['target_id']
                or value.get('IntentSha256') != digest(payload(command_intent))
                or value.get('Status') not in {'Pending', 'InProgress', 'Unknown', 'Interrupted',
                                              'Success', 'Failed', 'TimedOut'}):
            raise ValueError('SSH invocation identity, intent or status differs')
        base = {'CommandId', 'TargetId', 'IntentSha256', 'Status'}
        terminal = {'ResponseCode', 'StandardOutputContent', 'StandardErrorContent', 'StatusDetails'}
        if set(value) != (base | terminal if value['Status'] in {'Success', 'Failed', 'TimedOut'} else base):
            raise ValueError('SSH invocation fields differ')
        if 'ResponseCode' in value:
            code = value['ResponseCode']
            if (type(code) is not int or (value['Status'] == 'Success' and code != 0)
                    or (value['Status'] == 'Failed' and code == 0)
                    or (value['Status'] == 'TimedOut' and code != 124)):
                raise ValueError('invalid SSH invocation response code')
            for key in terminal - {'ResponseCode'}:
                if not isinstance(value[key], str) or len(value[key].encode()) > 128 * 1024:
                    raise ValueError('invalid or oversized SSH invocation output')
        return value
    if (not isinstance(value, dict) or value.get('CommandId') != command_id
            or value.get('InstanceId') != host['instance_id']
            or not isinstance(value.get('Status'), str)):
        raise ValueError('transport invocation identity or status differs')
    fields = {'CommandId', 'InstanceId', 'Status', 'StatusDetails', 'ResponseCode',
              'ExecutionStartDateTime', 'ExecutionEndDateTime',
              'StandardOutputContent', 'StandardErrorContent'}
    result = {}
    for key in fields & value.keys():
        item = value[key]
        if key == 'ResponseCode':
            if type(item) is not int:
                raise ValueError('invalid invocation response code')
        elif not isinstance(item, str) or len(item.encode('utf-8')) > 128 * 1024:
            raise ValueError('invalid or oversized invocation field')
        result[key] = item
    return result


def validate_run(value, host, run_id):
    identity(run_id)
    if (not isinstance(value, dict) or value.get('run_id') != run_id
            or value.get('host') != host
            or value.get('remote_directory') != '/var/lib/host-deploy/' + run_id
            or not re.fullmatch(r'[0-9a-f]{64}', str(value.get('source_sha256', '')))):
        raise ValueError('legacy runner manifest host or run identity differs')
    for key in ('command_ids', 'recovery_command_ids'):
        ids = value.get(key, [] if key == 'recovery_command_ids' else None)
        if not isinstance(ids, list):
            raise ValueError('missing or invalid legacy command identities')
        for identifier in ids:
            command_identity(identifier)
    return value
