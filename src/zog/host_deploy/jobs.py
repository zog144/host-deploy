"""Generic asynchronous jobs. Unknown submission outcomes are never blindly replayed."""
import hashlib
import json
import os
from pathlib import Path
import re
import shlex
import uuid

from .workspace import locked, save
from .provision import configuration, Cloud, make_request
from .runner import Host


def sha(path):
    result=hashlib.sha256()
    with Path(path).open('rb') as source:
        for block in iter(lambda:source.read(1024*1024),b''): result.update(block)
    return result.hexdigest()


def validate(recipe):
    if set(recipe)-{'command','timeout_seconds','outputs','environment','publication'}: raise ValueError('Unknown recipe field')
    if not isinstance(recipe.get('command'),list) or not recipe['command'] or not all(isinstance(s,str) and s and '\x00' not in s for s in recipe['command']): raise ValueError('command must be a nonempty argv list')
    if type(recipe.get('timeout_seconds')) is not int or not 1<=recipe['timeout_seconds']<=23*3600: raise ValueError('timeout_seconds must be 1..82800')
    if not isinstance(recipe.get('outputs'),list): raise ValueError('outputs must be a list of relative paths')
    for name in recipe['outputs']:
        if not isinstance(name,str) or not name or Path(name).is_absolute() or '..' in Path(name).parts: raise ValueError('Unsafe output path')
    environment=recipe.get('environment',{})
    if not isinstance(environment,dict) or not all(re.fullmatch('[A-Za-z_][A-Za-z0-9_]*',k) and isinstance(v,str) and '\x00' not in v for k,v in environment.items()): raise ValueError('Invalid environment')
    if 'publication' in recipe:
        publication=recipe['publication']
        if set(publication)!={'store','retention_seconds'} or not Path(publication['store']).is_absolute():
            raise ValueError('Publication requires an absolute mounted store path and retention_seconds')
        if type(publication['retention_seconds']) is not int or not 60<=publication['retention_seconds']<=31536000:
            raise ValueError('Invalid publication retention')
    return recipe


def record_path(root,name):
    if not re.fullmatch('[a-zA-Z0-9_-]{1,80}',name): raise ValueError('Use a simple job name')
    return Path(root)/'jobs'/(name+'.json')


def shell_python(code):
    return 'python3 -c '+shlex.quote(code)


def remote_status(host,record):
    code=Path(__file__).with_name('remote_control.py').read_text().split("if __name__ == '__main__':")[0]
    code += f'''
p = Path({record['remote_directory']!r})
unit = {record['unit']!r}
expected = {record['job_id']!r}
dispatch = None
for name in ('dispatch.json', 'status.json'):
    if (p/name).exists():
        value = json.loads((p/name).read_text())
        if value.get('job_id') != expected:
            raise RuntimeError('Remote job identity differs')
        if name == 'dispatch.json':
            dispatch = value
value = status(p, unit)
value.update(expected_job_id=expected, expected_unit=unit, dispatch=dispatch)
print(json.dumps(value))
'''
    return json.loads(host.command(shell_python(code)))

def observe_submission(host, record):
    identifier = record.get('dispatch_command_id')
    if identifier is not None:
        invocation = host.inspect_command(identifier)
        if invocation is not None:
            if (invocation.get('CommandId') != identifier
                    or invocation.get('InstanceId') != record['host']['instance_id']):
                raise ValueError('Dispatch SSM invocation identity differs')
        record['dispatch_command_observation'] = {
            'command_id': identifier, 'status': None if invocation is None else invocation.get('Status')}
    record['observed'] = remote_status(host, record)


def serialized(code):
    return 'flock -w 30 /run/host-deploy-control.lock ' + shell_python(code)


def workspace_lifetime(root, workspace, config):
    """Resolve only existing, identity-bound Workspace lineage.

    An adoption records ownership, not a temporary Host's original limit.
    Never manufacture launch evidence or infer persistent lifetime from absence.
    """
    from .checkpoint import validate as validate_checkpoint
    files = {
        'workspace.json': json.dumps(workspace),
        'host.json': json.dumps(config),
    }
    present = []
    for name in ('launch.json', 'adoption.json'):
        path = root / name
        if path.is_symlink():
            raise ValueError('Unsafe Workspace lifetime checkpoint')
        if path.exists():
            if not path.is_file() or path.stat().st_size > 1024 * 1024:
                raise ValueError('Unsafe Workspace lifetime checkpoint')
            files[name] = path.read_text()
            present.append(name)
    if len(present) != 1:
        raise ValueError('Job submission requires exactly one authentic launch or adoption checkpoint')
    try:
        evidence = json.loads(files[present[0]])
        if not isinstance(evidence, dict) or type(evidence.get('schema')) is not int:
            raise ValueError('Invalid lineage schema')
        validate_checkpoint(files)
    except (KeyError, TypeError, AttributeError, ValueError) as error:
        raise ValueError('Invalid Workspace lineage: ' + str(error)) from None
    if (not re.fullmatch(r'[0-9]{12}', str(config.get('account_id', '')))
            or not re.fullmatch(r'i-[0-9a-f]{8,32}', str(config.get('instance_id', '')))
            or not re.fullmatch(r'[a-z]{2}-[a-z]+-\d', str(config.get('region', '')))):
        raise ValueError('Invalid Workspace Host identity')
    if present[0] == 'adoption.json':
        if (config.get('ownership_epoch') != evidence['operation_id']
                or config.get('adoption_operation_id') != evidence['operation_id']):
            raise ValueError('Adoption ownership epoch differs')
        # Reconstruct the actual Gateway adoption request, using the same
        # validator and canonical digest as the producer. This is not a
        # general compiler-owner adoption or proof of external custody.
        from .gateway.adoption import validate_request, _digest
        request = {key: evidence[key] for key in (
            'schema', 'operation_id', 'workspace_id', 'instance_id', 'account_id',
            'region', 'missing_original_checkpoint', 'operator_authorization',
            'saved_state_hashes', 'expected_writer_set', 'writer_acknowledgements')}
        request.update(name=workspace['name'], profile=workspace['profile'],
                       target_owner=evidence['owner'])
        normalized = validate_request(request)
        if (_digest(normalized) != evidence['request_sha256']
                or normalized != request):
            raise ValueError('Adoption request digest or canonical writer evidence differs')
        from datetime import datetime
        try:
            adopted_at = datetime.fromisoformat(evidence['adopted_at'])
            if adopted_at.tzinfo is None:
                raise ValueError('Missing timezone')
        except (TypeError, ValueError):
            raise ValueError('Invalid adoption completion timestamp') from None
        if config.get('lifetime') != 'persistent':
            raise ValueError('Adopted Workspace lacks an authoritative persistent lifetime or temporary uptime limit')
        return 'persistent', None, None
    if (evidence.get('schema') != 1 or evidence.get('phase') != 'created'
            or config.get('ownership_epoch') is not None
            or config.get('adoption_operation_id') is not None):
        raise ValueError('Launch checkpoint is not a completed original launch')
    specification = evidence.get('specification')
    if not isinstance(specification, dict):
        raise ValueError('Launch checkpoint lacks the Host lifetime specification')
    request = evidence.get('request')
    if (not isinstance(request, dict) or not isinstance(request.get('ClientToken'), str)
            or not re.fullmatch(r'[0-9a-f]{32}', request['ClientToken'])):
        raise ValueError('Launch checkpoint lacks original request or ClientToken')
    if set(evidence) != {'schema','phase','account_id','instance_id','specification','request'}:
        raise ValueError('Unexpected original launch checkpoint fields')
    if any(not isinstance(specification.get(key), str) or not specification[key].strip()
           for key in ('image_id','instance_type','subnet_id','security_group_id','instance_profile','root_device')):
        raise ValueError('Invalid original launch specification identity fields')
    try:
        expected = make_request(workspace, specification, request['ClientToken'])
    except (KeyError, TypeError, ValueError, AttributeError) as error:
        raise ValueError('Invalid original launch specification: ' + str(error)) from None
    # JSON comparison also distinguishes bools from integers.
    if json.dumps(request, sort_keys=True) != json.dumps(expected, sort_keys=True):
        raise ValueError('Original launch request differs from specification or Workspace')
    lifetime = specification.get('lifetime', 'temporary')
    if lifetime not in ('persistent', 'temporary') or config.get('lifetime', 'temporary') != lifetime:
        raise ValueError('Host lifetime differs from launch specification')
    if 'maximum_uptime_minutes' not in specification:
        raise ValueError('Launch checkpoint lacks the Host uptime limit')
    minutes = specification['maximum_uptime_minutes']
    if lifetime == 'persistent':
        if minutes is not None:
            raise ValueError('Persistent launch must have a null uptime limit')
        return lifetime, None, request
    if type(minutes) is not int or not 10 <= minutes <= 1440:
        raise ValueError('Invalid temporary Host uptime limit')
    return lifetime, minutes * 60, request


def lifetime_probe(lifetime, limit, timeout):
    """Read-only remote check, usable again inside the serialized dispatch."""
    return ('lifetime, limit, job_timeout = ' + repr((lifetime, limit, timeout)) + '\n' + r'''
import math, os, stat, subprocess, time
from pathlib import Path

def check_lifetime(ok, message):
    if not ok:
        raise RuntimeError(message)

def expiry_properties(unit):
    result = subprocess.run(['/usr/bin/systemctl', '--no-pager', '--all', 'show',
        '--property=LoadState,ActiveState,UnitFileState,Job', unit],
        capture_output=True, text=True, timeout=15)
    values = {}
    for line in result.stdout.splitlines():
        key, sep, value = line.partition('=')
        check_lifetime(sep and key not in values, 'Invalid expiry unit properties')
        values[key] = value
    check_lifetime(set(values) == {'LoadState','ActiveState','UnitFileState','Job'},
                   'Expiry unit properties unavailable')
    # Some systemd versions report not-found with a nonzero exit.
    check_lifetime(result.returncode == 0 or
                   (values['LoadState'] == 'not-found' and result.returncode == 1),
                   'Expiry unit inspection failed')
    check_lifetime(values['Job'] in ('', '0'), 'Expiry unit has a queued job')
    return values

timer = expiry_properties('host-deploy-expiry.timer')
service = expiry_properties('host-deploy-expiry.service')
check_lifetime(service['LoadState'] in ('loaded','masked','not-found') and
               service['ActiveState'] == 'inactive', 'Host expiry service is not inactive')
marker = Path('/etc/host-deploy-lifetime')
if lifetime == 'persistent':
    check_lifetime(limit is None, 'Unexpected persistent Host uptime limit')
    st = marker.lstat()
    check_lifetime(stat.S_ISREG(st.st_mode) and st.st_nlink == 1 and
                   st.st_uid == st.st_gid == 0 and not st.st_mode & 0o022 and
                   st.st_size <= 32 and marker.read_text().strip() == 'persistent',
                   'Persistent Host marker missing or unsafe')
    check_lifetime(timer['ActiveState'] == 'inactive' and
                   ((timer['LoadState'] == 'not-found' and timer['UnitFileState'] == '') or
                    (timer['LoadState'] in ('loaded','masked') and
                     timer['UnitFileState'] in ('disabled','masked'))),
                   'Persistent Host expiry timer is not disabled')
else:
    check_lifetime(lifetime == 'temporary' and type(limit) is int and
                   not marker.exists() and not marker.is_symlink(),
                   'Temporary Host lifetime evidence conflicts')
    check_lifetime(timer['LoadState'] == 'loaded' and timer['ActiveState'] == 'active',
                   'Temporary Host expiry timer is not active')
    # The effective monotonic timer deadline may be earlier than the saved
    # policy. Use the smaller budget; never extend or reset the timer.
    response = subprocess.check_output(['/usr/bin/busctl','get-property',
        'org.freedesktop.systemd1',
        '/org/freedesktop/systemd1/unit/host_2ddeploy_2dexpiry_2etimer',
        'org.freedesktop.systemd1.Timer','NextElapseUSecMonotonic'],
        text=True, timeout=15).split()
    check_lifetime(len(response) == 2 and response[0] == 't' and response[1].isascii()
                   and response[1].isdigit(), 'Expiry timer deadline unavailable')
    next_us = int(response[1])
    # Sample after the potentially slow busctl call, not before it.
    uptime = float(Path('/proc/uptime').read_text().split()[0])
    check_lifetime(0 < next_us < 2**64-1 and math.isfinite(uptime) and uptime >= 0,
                   'Invalid Host uptime or timer deadline')
    remaining = min(limit - uptime, next_us / 1000000 - time.monotonic())
    check_lifetime(remaining > job_timeout + 120, 'Insufficient remaining host uptime for this job')
print('ZOG_JOB_LIFETIME_OK')
''')


def verify_host_lifetime(workspace, config, host, lifetime, limit, timeout, request):
    # Cloud.owned binds account/instance and ownership tags. Lifetime is a
    # separate current observation, never taken from an unverified host.json.
    instance = Cloud(workspace).owned(config['instance_id'], config['account_id'])
    tags = [tag.get('Value') for tag in instance.get('Tags', [])
            if tag.get('Key') == 'ZogLifetime']
    if (instance.get('InstanceId') != config['instance_id']
            or instance.get('State', {}).get('Name') != 'running'
            or tags != [lifetime]):
        raise ValueError('Live Host identity, state or lifetime tag differs from Workspace evidence')
    if request is not None:
        for key in ('ClientToken','ImageId','InstanceType'):
            if instance.get(key) != request[key]:
                raise ValueError('Live Host differs from original launch ' + key)
    code = lifetime_probe(lifetime, limit, timeout)
    if host.command('python3 -I -c ' + shlex.quote(code)) != 'ZOG_JOB_LIFETIME_OK':
        raise ValueError('Host lifetime readback was not established')


def submit(directory,name,source,recipe,transfer='ssm'):
    """Submit a fresh job or observe an already fenced submission.

    A prepared record may retry the same inputs, Host and transfer route only
    after a fresh lifetime preflight. Failed or interrupted transfers can leave
    remote files and S3 objects; this API neither deletes them nor changes
    their custody. Once submitting is durable, even not_submitted/inactive
    observations or final admission refusal do not permit another send.
    """
    validate(recipe)
    source=Path(source).resolve()
    if not source.is_file(): raise ValueError('Source ZIP is required')
    if source.stat().st_size>1024**3: raise ValueError('Source archive exceeds 1 GiB')
    if transfer not in {'ssm','s3'}: raise ValueError('Unknown transfer backend')
    if transfer=='ssm' and source.stat().st_size>2*1024*1024: raise ValueError('Use S3 for sources above 2 MiB')
    with locked(directory) as root:
        workspace,config=configuration(root)
        path=record_path(root,name)
        fingerprint=sha(source)
        if path.exists():
            record=json.loads(path.read_text())
            if record['source_sha256']!=fingerprint or record['recipe']!=recipe or record['host']!=config or record.get('transfer')!=transfer:
                raise ValueError('Existing job is bound to different inputs or host')
        else:
            identity=uuid.uuid4().hex
            record={'schema':1,'name':name,'job_id':identity,'source_sha256':fingerprint,'recipe':recipe,'host':config,
                    'remote_directory':'/var/lib/host-deploy/jobs/'+identity,'unit':'host-deploy-job-'+identity+'.service',
                    'phase':'prepared','transfer':transfer}
        if record['phase'] in {'submitted','submitting','collected','cancelled'}:
            observe_submission(Host(config), record)
            save(path,record)
            return record
        if record['phase'] != 'prepared':
            raise ValueError('Unknown job submission phase')
        lifetime, limit, request = workspace_lifetime(root, workspace, config)
        host=Host(config)
        verify_host_lifetime(workspace, config, host, lifetime, limit, recipe['timeout_seconds'], request)
        # Commit the prepared identity before any remote input or S3 object.
        if not path.exists():
            save(path,record)
        remote=record['remote_directory']
        host.command('install -d -m 700 '+remote)
        # Once dispatch starts, inputs are never overwritten through this API.
        if transfer=='s3':
            from .bulk import Bulk
            Bulk(root).send(host,source,remote+'/source.zip',record['job_id'])
        else: host.upload(source.read_bytes(),remote+'/source.zip')
        if host.command('sha256sum '+remote+'/source.zip').split()[0]!=fingerprint: raise ValueError('Remote source hash mismatch')
        host.upload(Path(__file__).with_name('job_worker.py').read_bytes(),remote+'/worker.py')
        if 'publication' in recipe:
            host.upload(Path(__file__).with_name('artifacts.py').read_bytes(),remote+'/artifacts.py')
        host.upload(json.dumps(record).encode(),remote+'/job.json')
        # Transfers can consume the remaining budget. Recheck before committing
        # submitting, then repeat the local Host check under the dispatch lock.
        verify_host_lifetime(workspace, config, host, lifetime, limit, recipe['timeout_seconds'], request)
        probe = lifetime_probe(lifetime, limit, recipe['timeout_seconds'])
        record['phase']='submitting'
        save(path,record)
        control=Path(__file__).with_name('remote_control.py').read_text().split("if __name__ == '__main__':")[0]
        code=control+f'''\nimport json,subprocess,sys,fcntl,os
from pathlib import Path
sys.path.insert(0,{remote!r})
from worker import save
p=Path({remote!r})
if reboot_busy(): raise RuntimeError('Reboot workflow owns this host')
if Path('/run/host-deploy-draining').exists(): raise RuntimeError('Host is draining for shutdown')
with (p/'dispatch.lock').open('a') as lock:
 fcntl.flock(lock,fcntl.LOCK_EX)
 if (p/'cancel.json').exists(): raise RuntimeError('Job was cancelled')
 if (p/'dispatch.json').exists():
  print('already recorded')
 else:
  exec({probe!r}, {{}})
  save(p/'dispatch.json',{{'job_id':{record['job_id']!r},'state':'submitting'}})
  subprocess.run(['systemd-run','--quiet','--collect','--unit='+{record['unit']!r},'--property=Type=exec','--property=KillMode=control-group','--property=TimeoutStopSec=10','--property=RuntimeMaxSec={recipe['timeout_seconds']+90}','/usr/bin/python3',str(p/'worker.py'),'run',str(p)],check=True)
  save(p/'dispatch.json',{{'job_id':{record['job_id']!r},'state':'submitted'}})
  print('submitted')'''
        identifier = host.submit_command(serialized(code))
        # The send reply may be lost. Once a command identity is known,
        # durably bind it before waiting; never resend a submitting job.
        record['dispatch_command_id'] = identifier
        save(path, record)
        host.wait_command(identifier)
        record['phase']='submitted'
        save(path,record)
        return record


def inspect(directory,name):
    with locked(directory) as root:
        _,config=configuration(root)
        path=record_path(root,name)
        record=json.loads(path.read_text())
        if record['host']!=config: raise ValueError('Job host mismatch')
        observe_submission(Host(config), record)
        save(path,record)
        return record


def collect(directory,name,output,transfer='ssm'):
    with locked(directory) as root:
        _,config=configuration(root)
        path=record_path(root,name)
        record=json.loads(path.read_text())
        if record['host']!=config: raise ValueError('Job host mismatch')
        host=Host(config)
        status=remote_status(host,record)
        if status['state'] not in {'succeeded','failed','timed_out','interrupted','cancelled'} or status['unit_state'] in {'active','activating','deactivating'}:
            raise RuntimeError('Job is not terminal; inspect it again later')
        remote=record['remote_directory']
        # Record interruption diagnosis separately; do not replace original status.
        host.upload(json.dumps(status).encode(),remote+'/observation.json')
        # Cancellation may precede source/worker staging. Supply a separate collector
        # and create the evidence manifest only if dispatch never supplied one.
        host.command(shell_python('from pathlib import Path; p=Path('+repr(remote+'/job.json')+'); '+
            'p.exists() or p.write_text('+repr(json.dumps(record))+')'))
        host.upload(Path(__file__).with_name('job_worker.py').read_bytes(),remote+'/collector.py')
        metadata=json.loads(host.command('python3 '+remote+'/collector.py collect '+remote,seconds=300))
        output=Path(output)
        if output.exists(): raise ValueError('Output already exists')
        output.parent.mkdir(parents=True,exist_ok=True)
        temporary=output.with_name(output.name+'.partial')
        if transfer=='s3':
            from .bulk import Bulk
            Bulk(root).receive(host,remote+'/results.tar.gz',temporary,record['job_id'],metadata)
        elif transfer=='ssm':
            from .transfer import download
            download(host,remote+'/results.tar.gz',temporary)
        else: raise ValueError('Unknown transfer backend')
        if temporary.stat().st_size!=metadata['bytes'] or sha(temporary)!=metadata['sha256']:
            raise ValueError('Collected evidence hash/length mismatch')
        with temporary.open('rb') as stream: os.fsync(stream.fileno())
        os.link(temporary,output)
        temporary.unlink()
        descriptor=os.open(output.parent,os.O_DIRECTORY)
        try: os.fsync(descriptor)
        finally: os.close(descriptor)
        record.update(phase='collected',observed=status,result_sha256=metadata['sha256'],result_path=str(output.resolve()))
        save(path,record)
        return record


def cancel(directory, name):
    """Durable cancel intent followed by systemd cgroup termination; retry is safe."""
    with locked(directory) as root:
        _, config = configuration(root)
        path = record_path(root, name)
        record = json.loads(path.read_text())
        if record['host'] != config: raise ValueError('Job host mismatch')
        host = Host(config)
        remote = record['remote_directory']
        # Reconcile a possibly lost cancellation reply through remote evidence.
        record['cancel_requested'] = True
        save(path, record)
        code = Path(__file__).with_name('remote_control.py').read_text().split("if __name__ == '__main__':")[0]
        code += f"""
import os, tempfile, time
root = Path({remote!r})
unit = {record['unit']!r}
root.mkdir(parents=True, exist_ok=True)
value = status(root, unit)
if value['state'] not in TERMINAL or value['unit_state'] in ACTIVE:
 descriptor, temporary = tempfile.mkstemp(dir=root)
 with os.fdopen(descriptor, 'w') as stream:
  json.dump({{'job_id': {record['job_id']!r}, 'requested_at': time.time()}}, stream)
  stream.flush(); os.fsync(stream.fileno())
 os.replace(temporary, root/'cancel.json')
 descriptor = os.open(root, os.O_DIRECTORY)
 os.fsync(descriptor); os.close(descriptor)
 if value['unit_state'] in ACTIVE:
  subprocess.run(['systemctl', 'stop', unit], check=True, timeout=45)
print(json.dumps(status(root, unit)))
"""
        record['observed'] = json.loads(host.command(serialized(code), seconds=90))
        record['phase'] = 'cancelled' if record['observed']['state'] == 'cancelled' else record['phase']
        save(path, record)
        return record


def publish(directory,name):
    with locked(directory) as root:
        _,config=configuration(root)
        record=json.loads(record_path(root,name).read_text())
        if record['host']!=config: raise ValueError('Job host mismatch')
        if 'publication' not in record['recipe']: raise ValueError('Job has no publication target')
        host=Host(config)
        status=remote_status(host,record)
        if status['unit_state'] in {'active','activating','deactivating'}: raise RuntimeError('Job still active')
        remote=record['remote_directory']
        return json.loads(host.command('python3 '+remote+'/worker.py publish '+remote,seconds=300))
