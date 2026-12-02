"""Offline use of the real adoption publisher and lifetime decision API."""
import json
import os
import zipfile
from pathlib import Path
from types import SimpleNamespace

import pytest

from zog.host_deploy.gateway import adoption, lifetime_decision as decision
from zog.host_deploy import checkpoint, jobs
from zog.host_deploy.workspace import save

AT='2026-12-01T20:00:00Z'


@pytest.fixture
def case(tmp_path):
    root=tmp_path/'gateway'
    root.mkdir(mode=0o700)
    request=adoption.validate_request({
        'schema':1,'operation_id':'a'*32,'workspace_id':'b'*32,'name':'compiler',
        'profile':None,'region':'us-east-1','account_id':'123456789012',
        'instance_id':'i-0123456789abcdef0','target_owner':adoption.OWNER,
        'missing_original_checkpoint':True,'operator_authorization':'original adoption approval',
        'saved_state_hashes':{'archive':'c'*64},
        'expected_writer_set':['writer-a','writer-b'],
        'writer_acknowledgements':[{'writer':w,'acknowledgement':'quiesced','quiesced':True}
                                   for w in ('writer-a','writer-b')]})
    state=SimpleNamespace(lifetime=None,calls=[],output='ZOG_JOB_LIFETIME_OK',
                          bad_invocation=False)
    class Cloud:
        def __init__(self, workspace):
            assert workspace==adoption._workspace_value(request)
        def account(self):
            return request['account_id']
        def owned(self, instance, account):
            assert (instance,account)==(request['instance_id'],request['account_id'])
            state.calls.append('cloud')
            tags={'ManagedBy':'host-deploy','ZogWorkspace':request['workspace_id']}
            if state.lifetime is not None:
                tags['ZogLifetime']=state.lifetime
            return {'InstanceId':instance,'State':{'Name':'running'},'InstanceType':'m6i.large',
                    'Tags':[{'Key':k,'Value':v} for k,v in tags.items()]}
    record=adoption._prepare(root,request,at=AT,cloud_factory=Cloud)
    record.update(phase='marker_confirmed',marker_confirmed_at=AT)
    adoption._commit_local(root,record,at=AT,cloud_factory=Cloud)
    target=root/'workspaces'/request['workspace_id']
    paths=[root/'adoptions'/('a'*32+'.json'),target/'adoption.json',
           target/'workspace.json',target/'gateway-owner.json',root/'ownership'/('b'*32+'.json')]
    original={p:p.read_bytes() for p in paths}
    old=(target/'host.json').read_bytes()
    value={k:request[k] for k in ('workspace_id','instance_id','account_id','region')}
    value.update(schema=1,adoption_operation_id='a'*32,ownership_epoch='a'*32,
                 lifetime='persistent',adoption_record_sha256=decision.sha(original[paths[0]]),
                 adoption_sha256=decision.sha(original[paths[1]]),
                 original_host_sha256=decision.sha(old),
                 operator_authorization='owner decision: always on; evidence fixture')
    state.lifetime='persistent';state.calls.clear()
    class Host:
        def __init__(self, config):
            assert config==json.loads(old)
            assert config['ownership_epoch']=='a'*32
        def submit_command(self, script):
            assert 'ZOG_JOB_LIFETIME_OK' in script and 'python3 -I -c' in script
            state.calls.append('probe')
            return 'read-only-command'
        def wait_command(self, identifier):
            assert identifier=='read-only-command'
            return state.output
        def inspect_command(self, identifier):
            return {'CommandId':identifier,'InstanceId':('i-other' if state.bad_invocation
                         else request['instance_id']),'Status':'Success','StandardOutputContent':state.output}
    state.root=root;state.target=target;state.value=value;state.original=original
    state.old=old;state.cloud=Cloud;state.host=Host
    return state


def run(case, **kwargs):
    return decision.record_decision(case.root,case.value,cloud_factory=case.cloud,
                                    host_factory=case.host,at=AT,**kwargs)


def unchanged(case):
    assert all(p.read_bytes()==raw for p,raw in case.original.items())


def test_record_and_idempotent_readback(case):
    assert run(case,status_only=True)['phase']=='not-recorded'
    assert case.calls==[]
    result=run(case)
    assert result['phase']=='applied'
    assert case.calls==['cloud','probe','cloud']
    unchanged(case)
    config=json.loads((case.target/'host.json').read_bytes())
    assert config==json.loads(case.old)|{'lifetime':'persistent'}
    workspace=json.loads((case.target/'workspace.json').read_bytes())
    # Exact PR67's retained-adoption admission rule, unchanged.
    assert jobs.workspace_lifetime(case.target,workspace,config)==('persistent',None,None)
    receipt=(case.target/decision.RECEIPT).read_bytes()
    case.calls.clear()
    assert run(case)==result and run(case,status_only=True)==result
    assert case.calls==[]
    assert (case.target/decision.RECEIPT).read_bytes()==receipt
    unchanged(case)


@pytest.mark.parametrize('fault',['foreign-epoch','bad-record-hash','bad-adoption-hash',
                                  'wrong-instance','host-already-edited','tag','probe',
                                  'foreign-invocation','released-owner','old-job','symlink'])
def test_refusal_preserves_original(case,fault):
    if fault=='foreign-epoch':
        case.value['ownership_epoch']='d'*32
    elif fault=='bad-record-hash':
        case.value['adoption_record_sha256']='0'*64
    elif fault=='bad-adoption-hash':
        case.value['adoption_sha256']='0'*64
    elif fault=='wrong-instance':
        case.value['instance_id']='i-aaaaaaaa'
    elif fault=='host-already-edited':
        save(case.target/'host.json',json.loads(case.old)|{'lifetime':'persistent'})
    elif fault=='tag':
        case.lifetime=None
    elif fault=='probe':
        case.output='not confirmed'
    elif fault=='foreign-invocation':
        case.bad_invocation=True
    elif fault=='released-owner':
        save(case.target/'gateway-owner.json',{'schema':1,'workspace_id':'b'*32,'owner':'released'})
    elif fault=='old-job':
        save(case.target/'jobs/test.json',{'host':json.loads(case.old)})
    else:
        path=case.target/'adoption.json'
        path.rename(case.target/'other.json');path.symlink_to(case.target/'other.json')
    before=(case.target/'host.json').read_bytes()
    with pytest.raises((ValueError,OSError)):
        run(case)
    assert (case.target/'host.json').read_bytes()==before
    assert not (case.target/decision.RECEIPT).exists()


def test_interrupted_projection_reuses_original_receipt(case,monkeypatch):
    real=decision.save
    def fail(path,value):
        if path.name=='host.json':
            raise OSError('interrupted before projection')
        return real(path,value)
    with monkeypatch.context() as patch:
        patch.setattr(decision,'save',fail)
        with pytest.raises(OSError,match='interrupted'):
            run(case)
    assert (case.target/'host.json').read_bytes()==case.old
    receipt=(case.target/decision.RECEIPT).read_bytes()
    assert run(case,status_only=True)['phase']=='prepared'
    case.lifetime='temporary'
    with pytest.raises(ValueError,match='persistent policy'):
        run(case)
    assert (case.target/'host.json').read_bytes()==case.old
    case.lifetime='persistent'
    assert run(case)['phase']=='applied'
    assert (case.target/decision.RECEIPT).read_bytes()==receipt
    unchanged(case)


def test_conflicting_retry_and_export(case,tmp_path):
    run(case)
    original=case.value.copy()
    case.value['operator_authorization']='another decision'
    with pytest.raises(ValueError,match='receipt differs'):
        run(case)
    case.value=original
    archive=tmp_path/'checkpoint.zip'
    checkpoint.export(case.target,archive)
    restored=tmp_path/'restored'
    checkpoint.restore(archive,restored)
    assert (restored/decision.RECEIPT).read_bytes()==(case.target/decision.RECEIPT).read_bytes()
    assert (restored/'adoption.json').read_bytes()==(case.target/'adoption.json').read_bytes()
    assert (restored/'host.json').read_bytes()==(case.target/'host.json').read_bytes()
    unchanged(case)


def test_workspace_lock_blocks_decision(case):
    from zog.host_deploy.workspace import locked
    with locked(case.target):
        with pytest.raises(RuntimeError,match='workspace lock'):
            run(case)
    assert case.calls==[]
    assert not (case.target/decision.RECEIPT).exists()


def test_projected_without_receipt_held(case):
    save(case.target/'host.json',json.loads(case.old)|{'lifetime':'persistent'})
    with pytest.raises(ValueError,match='no decision'):
        run(case,status_only=True)


@pytest.mark.parametrize('boundary',['receipt','host'])
def test_rename_completed_before_barrier_failure(case,monkeypatch,boundary,tmp_path):
    receipt_path=case.target/decision.RECEIPT
    host_path=case.target/'host.json'
    name=receipt_path.name if boundary=='receipt' else host_path.name
    real_replace=os.replace
    real_fsync=os.fsync
    events=[]
    pending=None
    armed=True

    def identity(st):
        return st.st_dev, st.st_ino

    def replace(source,dest,*args,**kwargs):
        nonlocal pending
        result=real_replace(source,dest,*args,**kwargs)
        if Path(dest) in (receipt_path,host_path):
            pending=Path(dest).name
            events.append(('rename',pending))
        return result

    def fsync(fd):
        nonlocal pending,armed
        actual=identity(os.fstat(fd))
        if actual==identity(case.target.stat()):
            # Inject at the actual directory fsync, AFTER os.replace and
            # BEFORE any successful directory barrier for that rename.
            if armed and pending==name:
                assert (case.target/name).is_file()
                events.append(('failed-directory-sync',pending))
                armed=False
                raise OSError('rename visible but directory barrier failed')
            real_fsync(fd)
            events.append(('sync','directory'))
            pending=None
            return
        real_fsync(fd)
        for path in (receipt_path,host_path):
            if path.exists() and actual==identity(path.stat()):
                events.append(('sync',path.name))

    with monkeypatch.context() as patch:
        patch.setattr(os,'replace',replace)
        patch.setattr(os,'fsync',fsync)
        with pytest.raises(OSError,match='directory barrier'):
            run(case)
        assert not armed
        assert events[-2:]==[('rename',name),('failed-directory-sync',name)]
        receipt=receipt_path.read_bytes()
        receipt_inode=identity(receipt_path.stat())
        host_before=host_path.read_bytes()
        host_inode=identity(host_path.stat())
        if boundary=='receipt':
            assert host_before==case.old
            assert ('rename','host.json') not in events
            assert run(case,status_only=True)['phase']=='prepared'
            with pytest.raises(ValueError):
                checkpoint.export(case.target,tmp_path/'incomplete.zip')
        else:
            assert run(case,status_only=True)['phase']=='applied'
            assert json.loads(host_before)['lifetime']=='persistent'
        # Status reads consistency; it does not complete the failed barrier.
        assert events[-1]==('failed-directory-sync',name)
        events.clear()
        case.calls.clear()
        assert run(case)['phase']=='applied'
        if boundary=='receipt':
            assert case.calls==['cloud','probe','cloud']
            assert events==[('sync',receipt_path.name),('sync','directory'),
                            ('rename','host.json'),('sync','directory')]
        else:
            assert case.calls==[]
            assert events==[('sync',receipt_path.name),('sync','host.json'),
                            ('sync','directory')]
            assert host_path.read_bytes()==host_before
            assert identity(host_path.stat())==host_inode
        assert receipt_path.read_bytes()==receipt
        assert identity(receipt_path.stat())==receipt_inode
    unchanged(case)


def test_noncanonical_adoption_checkpoint_round_trip(case,tmp_path):
    # Original, valid JSON may have been saved by a different producer.
    # Format before the lifetime decision so the actual raw hashes are bound.
    for name,options in (
        ('workspace.json',dict(sort_keys=True,separators=(',',':'))),
        ('adoption.json',dict(sort_keys=True,indent=4)),
    ):
        path=case.target/name
        value=json.loads(path.read_bytes())
        raw=(' \n'+json.dumps(value,**options)+'\n\t').encode()
        assert raw!=path.read_bytes()
        path.write_bytes(raw)
        case.original[path]=raw
    case.value['adoption_sha256']=decision.sha(case.original[case.target/'adoption.json'])
    result=run(case)
    binding=result['receipt']['binding']
    assert binding['workspace_sha256']==decision.sha(case.original[case.target/'workspace.json'])
    assert binding['decision']['adoption_sha256']==decision.sha(case.original[case.target/'adoption.json'])
    archive=tmp_path/'checkpoint.zip'
    checkpoint.export(case.target,archive)
    restored=tmp_path/'restored'
    checkpoint.restore(archive,restored)
    reexport=tmp_path/'reexport.zip'
    checkpoint.export(restored,reexport)
    with zipfile.ZipFile(archive) as before, zipfile.ZipFile(reexport) as after:
        original=json.loads(before.read('checkpoint.json'))
        repeated=json.loads(after.read('checkpoint.json'))
        assert original['files']==repeated['files']
        assert set(before.namelist())==set(after.namelist())
        for name,digest in original['files'].items():
            assert before.read(name)==after.read(name)==(restored/name).read_bytes()
            assert decision.sha(after.read(name))==digest
    # Portable bytes do not confer Gateway custody; no owner record is exported.
    assert not (restored/'gateway-owner.json').exists()
    workspace=json.loads((restored/'workspace.json').read_bytes())
    config=json.loads((restored/'host.json').read_bytes())
    assert jobs.workspace_lifetime(restored,workspace,config)==('persistent',None,None)
    unchanged(case)


def test_dispatcher_lock_blocks_decision(case):
    from zog.host_deploy.gateway.ledger import dispatcher_lock
    with dispatcher_lock(case.root):
        with pytest.raises(RuntimeError,match='dispatcher'):
            run(case)
    assert case.calls==[]


def test_rehashed_original_request_mismatch_is_denied(case):
    path=case.root/'adoptions'/('a'*32+'.json')
    record=json.loads(path.read_bytes())
    record['request']['writer_acknowledgements'][0]['quiesced']=False
    record['request_sha256']=adoption._digest(record['request'])
    save(path,record)
    case.value['adoption_record_sha256']=decision.sha(path.read_bytes())
    with pytest.raises(ValueError):
        run(case)
    assert case.calls==[]
    assert (case.target/'host.json').read_bytes()==case.old
