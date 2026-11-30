"""Offline tests for submission admission; no AWS, real service, or journal."""
import hashlib
import json
import os
from pathlib import Path
import shlex
import stat
import subprocess
from types import SimpleNamespace
import uuid
import sys
from zog.host_deploy.gateway.adoption import validate_request, _digest

import pytest

from zog.host_deploy import jobs
from zog.host_deploy.workspace import initialize, save
from zog.host_deploy.runner import Host


RECIPE = {'command': ['true'], 'timeout_seconds': 30, 'outputs': []}


@pytest.fixture
def fixture(tmp_path, monkeypatch):
    root = tmp_path / 'workspace'
    workspace = initialize(root, 'compiler', None, 'us-east-1')
    config = {key: workspace[key] for key in ('workspace_id', 'region', 'profile')}
    config.update(instance_id='i-0123456789abcdef0', account_id='123456789012',
                  lifetime='persistent')
    epoch = uuid.uuid4().hex
    config.update(ownership_epoch=epoch, adoption_operation_id=epoch)
    adoption = dict(schema=1, operation_id=epoch, ownership_epoch=epoch,
                    workspace_id=config['workspace_id'], instance_id=config['instance_id'],
                    account_id=config['account_id'], region=config['region'],
                    owner='host-deploy-gateway', request_sha256='a'*64,
                    inventory_sha256='b'*64, missing_original_checkpoint=True,
                    operator_authorization='fixture owner handoff',
                    saved_state_hashes={'previous-state': 'c'*64},
                    expected_writer_set=['compiler-work'],
                    writer_acknowledgements=[{'writer':'compiler-work',
                        'acknowledgement':'quiesced', 'quiesced':True}],
                    adopted_at='2026-11-30T00:00:00Z')
    request = {key: adoption[key] for key in ('schema','operation_id','workspace_id',
        'instance_id','account_id','region','missing_original_checkpoint',
        'operator_authorization','saved_state_hashes','expected_writer_set','writer_acknowledgements')}
    request.update(name=workspace['name'],profile=workspace['profile'],target_owner=adoption['owner'])
    adoption['request_sha256'] = _digest(validate_request(request))
    save(root/'host.json', config)
    save(root/'adoption.json', adoption)
    source = tmp_path/'source.zip'
    source.write_bytes(b'fixture input')
    state = SimpleNamespace(root=root, workspace=workspace, config=config,
                            adoption=adoption, source=source, calls=[],
                            live_lifetime='persistent', live_state='running',
                            probe_results=['ZOG_JOB_LIFETIME_OK']*2, launch_request={}, failure=None, remote_dispatch=None, remote_status=None)

    class FakeCloud:
        def __init__(self, ws):
            assert ws == workspace
        def owned(self, instance, account):
            assert (instance, account) == (config['instance_id'], config['account_id'])
            state.calls.append('cloud-read')
            return {**{key: state.launch_request[key] for key in ('ClientToken','ImageId','InstanceType') if key in state.launch_request},
                    'InstanceId': instance, 'State': {'Name':state.live_state},
                    'Tags':[{'Key':'ZogLifetime','Value':state.live_lifetime}]}

    class FakeHost:
        def __init__(self, actual):
            assert actual == state.config
            state.calls.append('host')
        def command(self, command, **kwargs):
            if command.startswith('python3 -I -c '):
                state.calls.append('lifetime')
                result = state.probe_results.pop(0)
                if isinstance(result, Exception):
                    raise result
                return result
            if command.startswith('install -d '):
                state.calls.append('mkdir')
                return ''
            if command.startswith('sha256sum '):
                state.calls.append('hash')
                return jobs.sha(source) + '  source.zip'
            if command.startswith('python3 -c '):
                state.calls.append('status')
                return json.dumps(state.remote_status or {'state':'not_submitted','unit_state':'inactive',
                    'dispatch':state.remote_dispatch})
            raise AssertionError(command)
        def submit_command(self, command, **kwargs):
            state.calls.append('dispatch')
            assert command.startswith('flock -w 30 ')
            code = shlex.split(command)[-1]
            assert code.index('exec(') < code.index("save(p/'dispatch.json'")
            state.dispatch_code=code
            if state.failure == 'before-send':
                raise ConnectionError('before send')
            if state.failure == 'lost-send':
                state.remote_dispatch={'state':'submitting'}
                raise TimeoutError('lost send response')
            if state.failure in ('lost-wait','fence-failure','success-lost'):
                state.remote_dispatch={'state':'submitting' if state.failure=='fence-failure' else 'submitted'}
                if state.failure=='success-lost':
                    state.remote_status={'state':'succeeded','unit_state':'inactive','dispatch':state.remote_dispatch}
            return 'command-dispatch'
        def wait_command(self, identifier, **kwargs):
            assert identifier=='command-dispatch'
            assert json.loads((root/'jobs/test.json').read_text())['dispatch_command_id']==identifier
            state.calls.append('wait')
            if state.failure in ('lost-wait','success-lost'):
                raise TimeoutError('lost wait response')
            if state.failure=='fence-failure':
                raise RuntimeError('systemd-run failed')
            return 'submitted'
        def inspect_command(self, identifier):
            assert identifier=='command-dispatch'
            state.calls.append('inspect-command')
            return {'CommandId':identifier,'InstanceId':config['instance_id'],
                    'Status':'Failed' if state.failure=='fence-failure' else 'Success'}
        def upload(self, data, destination):
            state.calls.append('upload:' + Path(destination).name)
    class FakeBulk:
        def __init__(self, directory):
            state.calls.append('bulk-init')
        def send(self, host, source, destination, job_id):
            state.calls.append('s3-upload')
    monkeypatch.setattr(jobs, 'Cloud', FakeCloud)
    monkeypatch.setattr(jobs, 'Host', FakeHost)
    monkeypatch.setattr('zog.host_deploy.bulk.Bulk', FakeBulk)
    return state


def submit(state, transfer='ssm'):
    return jobs.submit(state.root, 'test', state.source, RECIPE, transfer=transfer)


def launch(state, lifetime='temporary', minutes=30):
    (state.root/'adoption.json').unlink()
    state.config.pop('ownership_epoch')
    state.config.pop('adoption_operation_id')
    state.config['lifetime'] = lifetime
    state.live_lifetime = lifetime
    save(state.root/'host.json', state.config)
    specification = dict(image_id='ami-test', instance_type='m6i.large', subnet_id='subnet-test',
        security_group_id='sg-test', instance_profile='role',root_device='/dev/xvda',volume_gib=8,
        lifetime=lifetime, maximum_uptime_minutes=minutes)
    valid_spec = specification | {'maximum_uptime_minutes': None if lifetime=='persistent' else 30}
    state.launch_request=jobs.make_request(state.workspace,valid_spec,'d'*32)
    save(state.root/'launch.json', dict(schema=1, phase='created',
        account_id=state.config['account_id'], instance_id=state.config['instance_id'],
        specification=specification, request=state.launch_request))


@pytest.mark.parametrize('transfer', ['ssm','s3'])
def test_adopted_persistent_job_checks_before_transfer_and_dispatch(fixture, transfer):
    before = (fixture.root/'adoption.json').read_bytes()
    record = submit(fixture, transfer)
    assert record['phase'] == 'submitted'
    calls = fixture.calls
    assert calls[:4] == ['host','cloud-read','lifetime','mkdir'][:4]
    assert calls.index('lifetime') < calls.index('mkdir')
    assert calls.count('lifetime') == 2 and calls[-2:] == ['dispatch','wait']
    assert calls.index('s3-upload' if transfer=='s3' else 'upload:source.zip') > calls.index('lifetime')
    assert (fixture.root/'adoption.json').read_bytes() == before
    assert not (fixture.root/'launch.json').exists()


@pytest.mark.parametrize('lifetime,minutes',[('persistent',None),('temporary',30)])
def test_completed_original_launch_supported(fixture,lifetime,minutes):
    launch(fixture,lifetime,minutes)
    assert submit(fixture)['phase']=='submitted'


@pytest.mark.parametrize('failure', ['missing','both','wrong-instance','wrong-epoch',
    'adopted-temporary','missing-lifetime','linked-adoption','unfinished-launch',
    'bad-limit','persistent-limit'])
@pytest.mark.parametrize('transfer',['ssm','s3'])
def test_bad_lineage_rejected_before_cloud_or_transfer(fixture,failure,transfer):
    path = fixture.root/'adoption.json'
    if failure=='missing':
        path.unlink()
    elif failure=='both':
        save(fixture.root/'launch.json', {})
    elif failure in ('wrong-instance','wrong-epoch'):
        field = 'instance_id' if failure=='wrong-instance' else 'ownership_epoch'
        save(path, fixture.adoption | {field:'different'})
    elif failure=='linked-adoption':
        other=fixture.root/'other.json'
        path.rename(other); path.symlink_to(other)
    elif failure in ('adopted-temporary','missing-lifetime'):
        if failure=='adopted-temporary':
            fixture.config['lifetime']='temporary'
        else:
            fixture.config.pop('lifetime')
        save(fixture.root/'host.json',fixture.config)
    else:
        launch(fixture, 'persistent' if failure=='persistent-limit' else 'temporary',
               True if failure=='bad-limit' else 30)
        if failure=='unfinished-launch':
            p=fixture.root/'launch.json'; save(p,json.loads(p.read_text())|{'phase':'submitting'})
    with pytest.raises(ValueError):
        submit(fixture,transfer)
    assert fixture.calls == []
    assert not (fixture.root/'jobs/test.json').exists()


@pytest.mark.parametrize('problem',['tag','state','probe'])
@pytest.mark.parametrize('transfer',['ssm','s3'])
def test_live_lifetime_disagreement_prevents_s3_and_ssm_transfer(fixture,problem,transfer):
    if problem=='tag':
        fixture.live_lifetime='temporary'
    elif problem=='state':
        fixture.live_state='stopped'
    else:
        fixture.probe_results=['wrong']
    with pytest.raises(ValueError):
        submit(fixture,transfer)
    assert not any(x=='mkdir' or x.startswith('upload:') or x.startswith('bulk') or x=='s3-upload' for x in fixture.calls)
    assert not (fixture.root/'jobs/test.json').exists()


@pytest.mark.parametrize('transfer',['ssm','s3'])
def test_expiry_during_transfer_does_not_dispatch(fixture,transfer):
    launch(fixture)
    fixture.probe_results=['ZOG_JOB_LIFETIME_OK',RuntimeError('Insufficient remaining host uptime')]
    with pytest.raises(RuntimeError,match='Insufficient'):
        submit(fixture,transfer)
    assert fixture.calls.count('lifetime')==2
    assert 'dispatch' not in fixture.calls
    assert json.loads((fixture.root/'jobs/test.json').read_text())['phase']=='prepared'


def test_unknown_submission_remains_observation_only(fixture,monkeypatch):
    record=submit(fixture)
    record['phase']='submitting'
    save(fixture.root/'jobs/test.json',record)
    (fixture.root/'adoption.json').unlink()
    fixture.calls.clear()
    monkeypatch.setattr(jobs,'remote_status',lambda *args: {'state':'unknown'})
    assert submit(fixture)['observed']=={'state':'unknown'}
    assert fixture.calls==['host','inspect-command']


def probe_fixture(tmp_path,monkeypatch,lifetime,remaining=300,uptime=100,
                  timer_active=None,service_active=False,marker_mode=0o644,after_inspection=None):
    import time
    marker=tmp_path/'lifetime'
    if lifetime=='persistent':
        marker.write_text('persistent\n')
        marker.chmod(marker_mode)
    up=tmp_path/'uptime'
    up.write_text(str(uptime)+' 0\n')
    actual_lstat=Path.lstat
    def fake_lstat(path):
        st=actual_lstat(path)
        if path==marker:
            return SimpleNamespace(st_mode=st.st_mode,st_uid=0,st_gid=0,
                                   st_nlink=st.st_nlink,st_size=st.st_size)
        return st
    monkeypatch.setattr(Path,'lstat',fake_lstat)
    def systemctl(args,**kwargs):
        if args[-1].endswith('.service'):
            values=['loaded','active' if service_active else 'inactive','static','0']
        elif (lifetime=='temporary' if timer_active is None else timer_active):
            values=['loaded','active','enabled','0']
        else:
            values=['not-found','inactive','','0']
        return SimpleNamespace(returncode=0,stdout='\n'.join(
            k+'='+v for k,v in zip(['LoadState','ActiveState','UnitFileState','Job'],values)))
    monkeypatch.setattr(subprocess,'run',systemctl)
    def busctl(*args,**kwargs):
        if after_inspection is not None:
            up.write_text(str(after_inspection)+' 0\n')
        return 't '+str(int((time.monotonic()+remaining)*1000000))
    monkeypatch.setattr(subprocess,'check_output',busctl)
    code=jobs.lifetime_probe(lifetime,None if lifetime=='persistent' else 1800,30)
    code=code.replace("'/etc/host-deploy-lifetime'",repr(str(marker))).replace("'/proc/uptime'",repr(str(up)))
    return code


def test_real_generated_lifetime_probe_positive_persistent(tmp_path,monkeypatch,capsys):
    exec(probe_fixture(tmp_path,monkeypatch,'persistent'),{})
    assert capsys.readouterr().out.strip()=='ZOG_JOB_LIFETIME_OK'


def test_real_generated_lifetime_probe_positive_temporary(tmp_path,monkeypatch,capsys):
    exec(probe_fixture(tmp_path,monkeypatch,'temporary'),{})
    assert capsys.readouterr().out.strip()=='ZOG_JOB_LIFETIME_OK'


@pytest.mark.parametrize('lifetime,kwargs',[
    ('temporary',{'remaining':100}),
    ('temporary',{'uptime':1700}),
    ('temporary',{'uptime':float('nan')}),
    ('temporary',{'timer_active':False}),
    ('persistent',{'timer_active':True}),
    ('persistent',{'service_active':True}),
    ('persistent',{'marker_mode':0o666}),
])
def test_real_generated_lifetime_probe_denies_conflicts(tmp_path,monkeypatch,lifetime,kwargs):
    with pytest.raises(RuntimeError):
        exec(probe_fixture(tmp_path,monkeypatch,lifetime,**kwargs),{})


def test_failed_adoption_guard_stops_shell_without_errexit(tmp_path):
    # Run the real generated shell prefix with a fake interpreter returning
    # nonzero, under a shell deliberately without set -e.
    fake=tmp_path/'python3';fake.write_text('#!/bin/sh\nexit 23\n');fake.chmod(0o755)
    sentinel=tmp_path/'payload-ran'
    host=Host.__new__(Host)
    host.ownership_guard={'fixture':'mismatch'}
    command=host._guarded_script('touch '+shlex.quote(str(sentinel)))
    result=subprocess.run(['/bin/sh','-c',command],env=os.environ|{'PATH':str(tmp_path)+':'+os.environ['PATH']})
    assert result.returncode==23
    assert not sentinel.exists()


@pytest.mark.parametrize('transfer',['ssm','s3'])
@pytest.mark.parametrize('defect',['missing-request','missing-token','wrong-userdata','wrong-tag',
    'empty-writers','unquiesced','wrong-writer','wrong-digest','wrong-owner'])
def test_full_lineage_validation(fixture,transfer,defect):
    if defect in ('missing-request','missing-token','wrong-userdata','wrong-tag'):
        launch(fixture)
        path=fixture.root/'launch.json'
        value=json.loads(path.read_text())
        if defect=='missing-request':
            value.pop('request')
        elif defect=='missing-token':
            value['request'].pop('ClientToken')
        elif defect=='wrong-userdata':
            value['request']['UserData']='changed'
        else:
            value['request']['TagSpecifications'][0]['Tags'][0]['Value']='other'
    else:
        path=fixture.root/'adoption.json'
        value=json.loads(path.read_text())
        if defect=='empty-writers':
            value.update(expected_writer_set=[],writer_acknowledgements=[])
        elif defect=='unquiesced':
            value['writer_acknowledgements'][0]['quiesced']=False
        elif defect=='wrong-writer':
            value['writer_acknowledgements'][0]['writer']='other'
        elif defect=='wrong-digest':
            value['request_sha256']='0'*64
        else:
            value['owner']='compiler'
    save(path,value)
    with pytest.raises(ValueError):
        submit(fixture,transfer)
    assert fixture.calls==[]


@pytest.mark.parametrize('transfer',['ssm','s3'])
@pytest.mark.parametrize('token',[None,'e'*32])
def test_live_original_token_required(fixture,transfer,token):
    launch(fixture)
    fixture.launch_request=dict(fixture.launch_request,ClientToken=token)
    with pytest.raises(ValueError,match='ClientToken'):
        submit(fixture,transfer)
    assert 'mkdir' not in fixture.calls and 's3-upload' not in fixture.calls


def test_slow_inspection_uses_latest_uptime(tmp_path,monkeypatch):
    with pytest.raises(RuntimeError,match='Insufficient'):
        exec(probe_fixture(tmp_path,monkeypatch,'temporary',uptime=1640,
                           after_inspection=1660,remaining=1000),{})


@pytest.mark.parametrize('transfer',['ssm','s3'])
@pytest.mark.parametrize('failure',['before-send','lost-send','lost-wait','fence-failure','success-lost'])
def test_actual_submit_failure_remains_observation_only(fixture,transfer,failure):
    fixture.failure=failure
    with pytest.raises((ConnectionError,TimeoutError,RuntimeError)):
        submit(fixture,transfer)
    retained=json.loads((fixture.root/'jobs/test.json').read_text())
    assert retained['phase']=='submitting'
    known=failure not in ('before-send','lost-send')
    assert retained.get('dispatch_command_id')==('command-dispatch' if known else None)
    fixture.calls.clear()
    observed=submit(fixture,transfer)
    assert observed['phase']=='submitting'
    assert fixture.calls==(['host','inspect-command','status'] if known else ['host','status'])
    assert observed['job_id']==retained['job_id']
    if known:
        assert observed['dispatch_command_observation']['command_id']=='command-dispatch'
    if failure=='success-lost':
        assert observed['observed']['state']=='succeeded'


@pytest.mark.parametrize('transfer',['ssm','s3'])
@pytest.mark.parametrize('failure',['final-probe','systemd-run','success'])
def test_generated_serialized_dispatch_fence(fixture,transfer,failure,monkeypatch,tmp_path):
    launch(fixture)
    record=submit(fixture,transfer)
    directory=tmp_path/'remote'
    directory.mkdir()
    code=fixture.dispatch_code.replace(record['remote_directory'],str(directory))
    code=code.replace('/var/lib/host-deploy/reboot-owner.json',str(tmp_path/'no-reboot'))
    code=code.replace('/run/host-deploy-draining',str(tmp_path/'no-drain'))
    real_probe=jobs.lifetime_probe('temporary',1800,RECIPE['timeout_seconds'])
    local_probe=probe_fixture(tmp_path,monkeypatch,'temporary',
                               remaining=100 if failure=='final-probe' else 300)
    code=code.replace(repr(real_probe),repr(local_probe))
    assert repr(local_probe) in code
    calls=[]
    original_run=subprocess.run
    def run(args,**kwargs):
        if args[0]=='systemd-run':
            calls.append(args)
            assert json.loads((directory/'dispatch.json').read_text())['state']=='submitting'
            if failure=='systemd-run':
                raise subprocess.CalledProcessError(1,args)
            return SimpleNamespace(returncode=0)
        return original_run(args,**kwargs)
    monkeypatch.setattr(subprocess,'run',run)
    monkeypatch.setitem(sys.modules,'worker',SimpleNamespace(save=save))
    monkeypatch.setattr(sys,'path',list(sys.path))
    if failure=='final-probe':
        with pytest.raises(RuntimeError,match='Insufficient'):
            exec(code,{})
        assert not (directory/'dispatch.json').exists() and calls==[]
    elif failure=='systemd-run':
        with pytest.raises(subprocess.CalledProcessError):
            exec(code,{})
        assert json.loads((directory/'dispatch.json').read_text())['state']=='submitting'
        exec(code,{})
        assert len(calls)==1
    else:
        exec(code,{})
        assert json.loads((directory/'dispatch.json').read_text())['state']=='submitted'
        exec(code,{})
        assert len(calls)==1


@pytest.mark.parametrize('defect',['none','mode','link','hardlink','foreign','epoch','ancestor'])
def test_real_generated_ownership_guard(tmp_path,monkeypatch,defect):
    root=tmp_path/'fixture-root'
    directory=root/'var/lib/host-deploy'
    directory.mkdir(parents=True)
    marker=directory/'ownership.json'
    guard={'schema':1,'owner':'host-deploy-gateway','ownership_epoch':'fixture'}
    marker.write_text(json.dumps(guard if defect!='epoch' else {'wrong':'epoch'}))
    marker.chmod(0o666 if defect=='mode' else 0o600)
    if defect=='link':
        marker.rename(directory/'other');marker.symlink_to(directory/'other')
    if defect=='hardlink':
        os.link(marker,directory/'other')
    if defect=='ancestor':
        directory.chmod(0o777)
    real_fstat=os.fstat
    real_stat=os.stat
    def metadata(st,foreign=False):
        return SimpleNamespace(st_mode=st.st_mode,st_uid=1000 if foreign else 0,
            st_gid=0,st_nlink=st.st_nlink,st_size=st.st_size,st_dev=st.st_dev,st_ino=st.st_ino)
    with monkeypatch.context() as patch:
        patch.setattr(os,'fstat',lambda fd: metadata(real_fstat(fd),
            defect=='foreign' and stat.S_ISREG(real_fstat(fd).st_mode)))
        patch.setattr(os,'stat',lambda *a,**kw: metadata(real_stat(*a,**kw)))
        host=Host.__new__(Host);host.ownership_guard=guard
        code=shlex.split(host._guarded_script('true'))[3]
        code=code.replace("os.open('/',", "os.open("+repr(str(root))+",")
        if defect=='none':
            exec(code,{})
        else:
            with pytest.raises((RuntimeError,OSError)):
                exec(code,{})


@pytest.mark.parametrize('transfer',['ssm','s3'])
def test_post_transfer_hold_retry_retains_prepared_identity(fixture,transfer):
    launch(fixture)
    fixture.probe_results=['ZOG_JOB_LIFETIME_OK',RuntimeError('budget exhausted')]
    with pytest.raises(RuntimeError,match='budget exhausted'):
        submit(fixture,transfer)
    path=fixture.root/'jobs/test.json'
    prior=json.loads(path.read_text())
    assert prior['phase']=='prepared'
    assert prior.get('dispatch_command_id') is None
    fixture.calls.clear()
    fixture.probe_results=['ZOG_JOB_LIFETIME_OK']*2
    with pytest.raises(ValueError,match='different inputs or host'):
        submit(fixture,'s3' if transfer=='ssm' else 'ssm')
    assert fixture.calls==[]
    result=submit(fixture,transfer)
    assert result['job_id']==prior['job_id']
    assert fixture.calls.index('lifetime')<fixture.calls.index('mkdir')
    assert result['phase']=='submitted'


def test_generated_status_binds_job_unit_and_remote_fence(tmp_path,monkeypatch):
    root=tmp_path/'job';root.mkdir()
    identity='a'*32
    unit='host-deploy-job-'+identity+'.service'
    record={'remote_directory':str(root),'unit':unit,'job_id':identity}
    save(root/'dispatch.json',{'job_id':identity,'state':'submitted'})
    save(root/'status.json',{'job_id':identity,'state':'succeeded'})
    def run(args,**kwargs):
        assert args==['systemctl','show',unit,'--property=ActiveState','--value']
        return SimpleNamespace(returncode=0,stdout='inactive\n',stderr='')
    monkeypatch.setattr(subprocess,'run',run)
    class LocalObservation:
        def command(self,script):
            import contextlib,io
            out=io.StringIO()
            with contextlib.redirect_stdout(out):
                exec(shlex.split(script)[-1],{})
            return out.getvalue()
    result=jobs.remote_status(LocalObservation(),record)
    assert result['expected_job_id']==identity and result['expected_unit']==unit
    assert result['dispatch']=={'job_id':identity,'state':'submitted'}
    assert result['state']=='succeeded' and result['unit_state']=='inactive'
    save(root/'status.json',{'job_id':'b'*32,'state':'succeeded'})
    with pytest.raises(RuntimeError,match='Remote job identity differs'):
        jobs.remote_status(LocalObservation(),record)
