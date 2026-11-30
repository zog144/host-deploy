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
    save(root/'host.json', config)
    save(root/'adoption.json', adoption)
    source = tmp_path/'source.zip'
    source.write_bytes(b'fixture input')
    state = SimpleNamespace(root=root, workspace=workspace, config=config,
                            adoption=adoption, source=source, calls=[],
                            live_lifetime='persistent', live_state='running',
                            probe_results=['ZOG_JOB_LIFETIME_OK']*2)

    class FakeCloud:
        def __init__(self, ws):
            assert ws == workspace
        def owned(self, instance, account):
            assert (instance, account) == (config['instance_id'], config['account_id'])
            state.calls.append('cloud-read')
            return {'InstanceId': instance, 'State': {'Name':state.live_state},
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
            if command.startswith('flock -w 30 '):
                state.calls.append('dispatch')
                code = shlex.split(command)[-1]
                assert "exec(" in code and "ZOG_JOB_LIFETIME_OK" in code
                assert code.index('exec(') < code.index("save(p/'dispatch.json'")
                return 'submitted'
            raise AssertionError(command)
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
    save(state.root/'launch.json', dict(schema=1, phase='created',
        account_id=state.config['account_id'], instance_id=state.config['instance_id'],
        specification=dict(lifetime=lifetime, maximum_uptime_minutes=minutes)))


@pytest.mark.parametrize('transfer', ['ssm','s3'])
def test_adopted_persistent_job_checks_before_transfer_and_dispatch(fixture, transfer):
    before = (fixture.root/'adoption.json').read_bytes()
    record = submit(fixture, transfer)
    assert record['phase'] == 'submitted'
    calls = fixture.calls
    assert calls[:4] == ['host','cloud-read','lifetime','mkdir'][:4]
    assert calls.index('lifetime') < calls.index('mkdir')
    assert calls.count('lifetime') == 2 and calls[-1] == 'dispatch'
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
def test_bad_lineage_rejected_before_cloud_or_transfer(fixture,failure):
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
        submit(fixture,'s3')
    assert fixture.calls == []
    assert not (fixture.root/'jobs/test.json').exists()


@pytest.mark.parametrize('problem',['tag','state','probe'])
def test_live_lifetime_disagreement_prevents_s3_and_ssm_transfer(fixture,problem):
    if problem=='tag':
        fixture.live_lifetime='temporary'
    elif problem=='state':
        fixture.live_state='stopped'
    else:
        fixture.probe_results=['wrong']
    with pytest.raises(ValueError):
        submit(fixture,'s3')
    assert not any(x=='mkdir' or x.startswith('upload:') or x.startswith('bulk') or x=='s3-upload' for x in fixture.calls)
    assert not (fixture.root/'jobs/test.json').exists()


def test_expiry_during_transfer_does_not_dispatch(fixture):
    launch(fixture)
    fixture.probe_results=['ZOG_JOB_LIFETIME_OK',RuntimeError('Insufficient remaining host uptime')]
    with pytest.raises(RuntimeError,match='Insufficient'):
        submit(fixture)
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
    assert fixture.calls==['host']


def probe_fixture(tmp_path,monkeypatch,lifetime,remaining=300,uptime=100,
                  timer_active=None,service_active=False,marker_mode=0o644):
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
    monkeypatch.setattr(subprocess,'check_output',lambda *args,**kwargs:
        't '+str(int((time.monotonic()+remaining)*1000000)))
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
