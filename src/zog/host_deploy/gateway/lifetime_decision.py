"""Record an already-authorized, already-effective persistent Gateway lifetime.

No tag, remote marker, timer, adoption, queue, or build mutation. This is a
local projection of an independently authorized policy, not a new adoption.
"""
import argparse
from datetime import datetime
import hashlib
import json
import os
from pathlib import Path
import re
import shlex
import stat

from .adoption import (OWNER, _digest, _identity, _host_configuration,
                       _ownership_lock, _workspace_value, validate_request)
from .ledger import dispatcher_lock, utc_now
from ..jobs import lifetime_probe
from ..provision import Cloud
from ..runner import Host
from ..workspace import locked, save

RECEIPT = 'persistent-lifetime-decision.json'
CONTRACT = 'host-deploy-gateway-persistent-lifetime-v1'


def require(ok, message):
    if not ok:
        raise ValueError(message)


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def directory(path):
    st = path.lstat()
    require(stat.S_ISDIR(st.st_mode) and st.st_uid == os.geteuid()
            and not st.st_mode & 0o022, 'Unsafe Gateway state directory: ' + str(path))


def read(path):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, 'rb') as stream:
        st = os.fstat(stream.fileno())
        require(stat.S_ISREG(st.st_mode) and st.st_uid == os.geteuid()
                and not st.st_mode & 0o022 and st.st_nlink == 1
                and 0 < st.st_size <= 1024 * 1024, 'Unsafe retained evidence: ' + str(path))
        raw = stream.read(1024 * 1024 + 1)
        current = path.lstat()
        fields = ('st_dev','st_ino','st_mode','st_uid','st_gid','st_nlink','st_size','st_mtime_ns')
        require(len(raw) == st.st_size and all(
            getattr(st, key) == getattr(current, key) for key in fields),
            'Retained evidence changed: ' + str(path))
    value = json.loads(raw)
    require(type(value) is dict, 'Expected an evidence object')
    return value, sha(raw)


def exists(path):
    return path.exists() or path.is_symlink()


def sync(path):
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def validate_decision(value):
    fields = {'schema','workspace_id','adoption_operation_id','ownership_epoch',
              'instance_id','account_id','region','lifetime','adoption_record_sha256',
              'adoption_sha256','original_host_sha256','operator_authorization'}
    require(type(value) is dict and set(value) == fields and type(value['schema']) is int
            and value['schema'] == 1 and value['lifetime'] == 'persistent',
            'Expected a persistent lifetime decision request')
    for key in ('workspace_id','adoption_operation_id','ownership_epoch'):
        _identity(value[key], key)
    require(value['ownership_epoch'] == value['adoption_operation_id'], 'Adoption epoch differs')
    for key in ('adoption_record_sha256','adoption_sha256','original_host_sha256'):
        require(type(value[key]) is str and re.fullmatch('[0-9a-f]{64}', value[key]), 'Invalid ' + key)
    for key, pattern in [('instance_id','i-[0-9a-f]{8,32}'),('account_id','[0-9]{12}'),
                         ('region','[a-z]{2}-[a-z]+-[0-9]')]:
        require(type(value[key]) is str and re.fullmatch(pattern,value[key]), 'Invalid ' + key)
    note = value['operator_authorization']
    require(type(note) is str and 0 < len(note.strip()) <= 512 and len(note) <= 512
            and all(ord(c) >= 32 for c in note), 'Bounded owner authorization reference required')
    return value


def lineage(root, target, decision):
    epoch = decision['adoption_operation_id']
    record, record_hash = read(root/'adoptions'/(epoch+'.json'))
    require(record_hash == decision['adoption_record_sha256']
            and record.get('schema') == 1 and record.get('phase') == 'owned',
            'Original completed adoption record differs')
    request = validate_request(record['request'])
    require(request == record['request'] and _digest(request) == record['request_sha256']
            and _digest(record['inventory']) == record['inventory_sha256'],
            'Original adoption request or inventory digest differs')
    require(record['operation_id'] == record['ownership_epoch'] == epoch
            and record['workspace_id'] == decision['workspace_id'], 'Original adoption epoch differs')
    for key in ('workspace_id','instance_id','account_id','region'):
        require(request[key] == decision[key] == record['inventory'][key], 'Adoption identity differs: '+key)
    require(record['inventory']['tags']['ManagedBy'] == 'host-deploy'
            and record['inventory']['tags']['ZogWorkspace'] == request['workspace_id'],
            'Original inventory ownership differs')
    workspace, workspace_hash = read(target/'workspace.json')
    require(workspace == _workspace_value(request), 'Workspace differs from original adoption')
    adoption, adoption_hash = read(target/'adoption.json')
    expected_adoption = {
        'schema':1, 'operation_id':epoch, 'workspace_id':request['workspace_id'],
        'instance_id':request['instance_id'], 'account_id':request['account_id'],
        'region':request['region'], 'owner':OWNER, 'ownership_epoch':epoch,
        'request_sha256':record['request_sha256'], 'inventory_sha256':record['inventory_sha256'],
        'missing_original_checkpoint':True, 'operator_authorization':request['operator_authorization'],
        'saved_state_hashes':request['saved_state_hashes'], 'expected_writer_set':request['expected_writer_set'],
        'writer_acknowledgements':request['writer_acknowledgements'], 'adopted_at':record['completed_at'],
    }
    require(adoption_hash == decision['adoption_sha256'] and adoption == expected_adoption,
            'Workspace adoption evidence differs')
    owner, owner_hash = read(target/'gateway-owner.json')
    require(owner == {'schema':1,'workspace_id':request['workspace_id'],'owner':OWNER},
            'Workspace is not Gateway-owned')
    ownership, ownership_hash = read(root/'ownership'/(request['workspace_id']+'.json'))
    require(ownership == {'schema':2,'workspace_id':request['workspace_id'],'owner':OWNER,
            'phase':'owned','ownership_epoch':epoch,'adoption_operation_id':epoch,
            'inventory_sha256':record['inventory_sha256'],'completed_at':record['completed_at']},
            'Gateway ownership record differs')
    require(not exists(target/'launch.json') and not exists(target/'retired.json'),
            'Workspace is retired or has contradictory lineage')
    old = _host_configuration(request, epoch=epoch,
                              lifetime=record['inventory']['tags'].get('ZogLifetime'))
    require(old.get('lifetime') in (None,'temporary'), 'Original adoption already recorded persistent lifetime')
    new = dict(old, lifetime='persistent')
    # workspace.save writes indent=2 plus newline. Bind exact projected bytes.
    projected_hash = sha((json.dumps(new, indent=2)+'\n').encode())
    return workspace, {
        'decision':decision, 'adoption_request_sha256':record['request_sha256'],
        'adoption_inventory_sha256':record['inventory_sha256'],
        'workspace_sha256':workspace_hash, 'gateway_owner_sha256':owner_hash,
        'ownership_sha256':ownership_hash, 'original_host':old,
        'projected_host':new, 'projected_host_sha256':projected_hash,
    }


def validate_receipt(receipt, binding):
    require(type(receipt) is dict and set(receipt) == {
        'schema','binding','observed','recorded_at','receipt_sha256'},
        'Invalid lifetime decision receipt')
    require(receipt['schema'] == CONTRACT and receipt['binding'] == binding
            and receipt['receipt_sha256'] == _digest({k:v for k,v in receipt.items()
                                                     if k != 'receipt_sha256'}),
            'Lifetime decision receipt differs')
    try:
        recorded = datetime.fromisoformat(receipt['recorded_at'])
        require(recorded.tzinfo is not None, 'Decision timestamp lacks timezone')
    except (TypeError, ValueError):
        raise ValueError('Invalid decision timestamp') from None
    original, projected = binding['original_host'], binding['projected_host']
    require(type(original) is dict and original.get('lifetime') in (None,'temporary')
            and projected == dict(original,lifetime='persistent')
            and binding['projected_host_sha256'] == sha((json.dumps(projected,indent=2)+'\n').encode()),
            'Invalid lifetime-only host projection')
    observed = receipt['observed']
    require(type(observed) is dict and set(observed) == {
        'instance_id','state','lifetime_tag','command_id','probe_sha256','probe_output'},
        'Invalid persistent policy evidence')
    require(observed['instance_id'] == binding['decision']['instance_id']
            and observed['state'] == 'running' and observed['lifetime_tag'] == 'persistent'
            and type(observed['command_id']) is str and 0 < len(observed['command_id']) <= 128
            and observed['probe_sha256'] == sha(lifetime_probe('persistent',None,1).encode())
            and observed['probe_output'] == 'ZOG_JOB_LIFETIME_OK',
            'Persistent policy evidence differs')
    return receipt


def observe(workspace, config, cloud_factory, host_factory):
    def cloud_check():
        instance = cloud_factory(workspace).owned(config['instance_id'],config['account_id'])
        tags = [tag.get('Value') for tag in instance.get('Tags',[])
                if tag.get('Key') == 'ZogLifetime']
        require(instance.get('InstanceId') == config['instance_id']
                and instance.get('State',{}).get('Name') == 'running'
                and tags == ['persistent'], 'Live EC2 persistent policy not established')
    cloud_check()
    probe = lifetime_probe('persistent',None,1)
    # Host guards every command against the exact protected adoption epoch.
    host = host_factory(config)
    command_id = host.submit_command('python3 -I -c '+shlex.quote(probe))
    output = host.wait_command(command_id)
    invocation = host.inspect_command(command_id)
    require(output == 'ZOG_JOB_LIFETIME_OK' and type(invocation) is dict
            and invocation.get('CommandId') == command_id
            and invocation.get('InstanceId') == config['instance_id']
            and invocation.get('Status') == 'Success'
            and invocation.get('StandardOutputContent','').strip() == output,
            'Persistent Host marker/timer inspection not confirmed')
    cloud_check()
    return {'instance_id':config['instance_id'],'state':'running','lifetime_tag':'persistent',
            'command_id':command_id,'probe_sha256':sha(probe.encode()),'probe_output':output}


def ensure_no_incompatible_history(target, projected):
    # Generic jobs/reboots bind the entire host config. Preserve those records;
    # do not make them inaccessible by silently changing their host snapshot.
    for name in ('jobs','reboots'):
        folder = target/name
        if exists(folder):
            directory(folder)
            for path in folder.glob('*.json'):
                value, _ = read(path)
                require(value.get('host') == projected,
                        'Existing '+name+' history needs separate compatibility review')


def record_decision(root, decision, *, status_only=False, cloud_factory=Cloud,
                    host_factory=Host, at=None):
    decision = validate_decision(decision)
    root = Path(root)
    directory(root)
    for name in ('ownership','adoptions','workspaces'):
        directory(root/name)
    target = root/'workspaces'/decision['workspace_id']
    directory(target)
    # These are the existing locks; Work also excludes privileged external
    # writers throughout the window. No remote build or policy-changing action.
    with dispatcher_lock(root), _ownership_lock(root), locked(target):
        workspace, binding = lineage(root,target,decision)
        path = target/RECEIPT
        current, current_hash = read(target/'host.json')
        original = current == binding['original_host'] and current_hash == decision['original_host_sha256']
        projected = current == binding['projected_host'] and current_hash == binding['projected_host_sha256']
        receipt = None
        if exists(path):
            receipt, _ = read(path)
            validate_receipt(receipt,binding)
            require(original or projected, 'Host projection differs from retained decision')
        else:
            require(original, 'Original host bytes differ; no decision may be manufactured')
        if projected and not status_only:
            # A prior rename may have succeeded before its directory fsync.
            for name in (RECEIPT,'host.json'):
                with (target/name).open('rb') as stream:
                    os.fsync(stream.fileno())
            sync(target)
        if status_only or projected:
            return {'phase':'applied' if projected else 'prepared' if receipt else 'not-recorded',
                    'receipt':receipt,'host_sha256':current_hash}
        ensure_no_incompatible_history(target,binding['projected_host'])
        observed = observe(workspace,current,cloud_factory,host_factory)
        # Recheck original evidence immediately before either durable write.
        require(lineage(root,target,decision) == (workspace,binding)
                and read(target/'host.json') == (current,current_hash),
                'Gateway evidence changed during live inspection')
        if receipt is None:
            receipt = {'schema':CONTRACT,'binding':binding,'observed':observed,
                       'recorded_at':at or utc_now()}
            receipt['receipt_sha256'] = _digest(receipt)
            validate_receipt(receipt,binding)
            save(path,receipt)
        else:
            require(read(path)[0] == receipt,'Decision receipt changed')
        # Retry even if the earlier rename succeeded but its fsync failed.
        with path.open('rb') as stream:
            os.fsync(stream.fileno())
        sync(target)
        save(target/'host.json',binding['projected_host'])
        require(read(target/'host.json') == (binding['projected_host'],binding['projected_host_sha256']),
                'Host projection readback differs')
        return {'phase':'applied','receipt':receipt,'host_sha256':binding['projected_host_sha256']}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--state-directory',required=True)
    parser.add_argument('action',choices=('record','status'))
    parser.add_argument('decision')
    args = parser.parse_args(argv)
    decision, _ = read(Path(args.decision))
    print(json.dumps(record_decision(args.state_directory,decision,
                                    status_only=args.action=='status'),sort_keys=True))


if __name__ == '__main__':
    main()
