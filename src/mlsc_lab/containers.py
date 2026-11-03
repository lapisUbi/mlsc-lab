from pathlib import Path
import json
import os
import shutil
import subprocess
import sys
from .common import ROOT,unique_id,write_json,read_json,digest,source_state
from .fixtures import prepare

BASE='docker.io/library/python:3.12.12-slim-bookworm@sha256:2986c55feb36e6cae00fa1fefb454283e4b33f35e75ff8bdd123b134130be301'

def recorded_command(out,args,name,timeout=300,env=None):
    try:
        p=subprocess.run(args,capture_output=True,text=True,timeout=timeout,env=env)
    except (subprocess.TimeoutExpired,OSError) as e:
        def text(value): return value.decode(errors='replace') if isinstance(value,bytes) else value or ''
        write_json(out/(name+'.json'),{'argv':args,'error':type(e).__name__,'stdout':text(getattr(e,'stdout',None)),'stderr':text(getattr(e,'stderr',None))})
        raise
    write_json(out/(name+'.json'),{'argv':args,'returncode':p.returncode,'stdout':p.stdout,'stderr':p.stderr})
    if p.returncode: raise RuntimeError(name+' failed; see '+str(out/(name+'.json')))
    return p.stdout

def remove_job(command,engine,name,label):
    return command([engine,'rm','--force',name],label)

def ensure_base(engine,out,command):
    """Use an exact locally present digest; pull only when that digest is absent."""
    p=subprocess.run([engine,'image','inspect',BASE],capture_output=True,text=True,timeout=30)
    write_json(out/'base-local-inspect.json',{'argv':[engine,'image','inspect',BASE],'returncode':p.returncode,'stdout':p.stdout,'stderr':p.stderr})
    if p.returncode: command([engine,'pull',BASE],'base-pull',300)
    return p.returncode==0

def run():
    out=ROOT/'results/raw'/unique_id('containers'); out.mkdir(parents=True)
    build_source=source_state()
    diagnostics=[]; engine=None
    for name in ['docker','podman']:
        if not shutil.which(name): continue
        try:
            p=subprocess.run([name,'info'],capture_output=True,text=True,timeout=30)
            diagnostics.append({'engine':name,'returncode':p.returncode,'stdout':p.stdout,'stderr':p.stderr})
            if p.returncode==0:
                if name=='podman':
                    info=json.loads(subprocess.check_output([name,'info','--format','json'],timeout=30))
                    if not info['host']['security']['rootless']: continue
                engine=name; break
        except (OSError,subprocess.TimeoutExpired,subprocess.CalledProcessError,ValueError,KeyError) as e:
            diagnostics.append({'engine':name,'error':type(e).__name__})
    write_json(out/'engine-diagnostics.json',diagnostics)
    if not engine:
        write_json(out/'status.json',{'status':'blocked','reason':'NO_ACCESSIBLE_CONTAINER_ENGINE'}); print(out); return 1
    def command(args,name,timeout=300):
        return recorded_command(out,args,name,timeout)
    try:
        # A separate dependency context contains only locked public wheels, never keys.
        wheels=ROOT/'.local/wheels'; wheels.mkdir(parents=True,exist_ok=True)
        command([sys.executable,'-m','pip','download','--require-hashes','--only-binary=:all:','--no-deps','-r',str(ROOT/'requirements.lock'),'-d',str(wheels)],'wheel-download',300)
        allowed={line.rsplit('sha256:',1)[1] for line in (ROOT/'requirements.lock').read_text().splitlines() if '--hash=sha256:' in line}
        dependency_dir=out/'dependency-context'; dependency_dir.mkdir()
        wheel_count=0
        for wheel in sorted(wheels.glob('*.whl')):
            if digest(wheel) in allowed:
                shutil.copyfile(wheel,dependency_dir/wheel.name); wheel_count+=1
        if wheel_count!=len(allowed): raise RuntimeError('Incomplete pinned wheel context')
        ensure_base(engine,out,command)
        command([engine,'build','--build-context','wheelhouse='+str(dependency_dir),'-t','mlsc-lab:local','-f',str(ROOT/'Dockerfile'),str(ROOT)],'build',900)
        base=json.loads(command([engine,'image','inspect',BASE],'base-inspect'))
        image=json.loads(command([engine,'image','inspect','mlsc-lab:local'],'image-inspect'))
        work=ROOT/'artifacts'/unique_id('container-work'); work.mkdir(parents=True)
        fixtures=prepare(work/'trusted-preparation')
        storage=work/'storage'; storage.mkdir()
        for case,template in [('E1','base'),('E7','dataset')]:
            shutil.copytree(fixtures/'templates'/template,storage/case); (storage/case/'signature.json').unlink()
        shutil.copyfile(fixtures/'training/alternate/model.skops',storage/'alternate.skops')
        staging=work/'consumer-staging'; staging.mkdir(mode=0o700)
        results=out/'consumer'; results.mkdir()
        roles={'signer':[(storage,'/artifacts','rw'),(ROOT/'.local/keys/private.pem','/keys/private.pem','ro')],
               'mutation':[(storage,'/artifacts','rw')],
               'consumer':[(storage,'/artifacts','ro'),(ROOT/'trust/public.pem','/trust/public.pem','ro'),(fixtures/'policies/current.json','/policy/current.json','ro'),(staging,'/staging','rw'),(results,'/results','rw')]}
        env={**os.environ,'LAB_WHEELS':str(dependency_dir),'LAB_UID':str(os.getuid()),'LAB_GID':str(os.getgid()),'LAB_ARTIFACTS':str(storage),'LAB_PRIVATE_KEY':str(ROOT/'.local/keys/private.pem'),'LAB_PUBLIC_KEY':str(ROOT/'trust/public.pem'),'LAB_POLICY':str(fixtures/'policies/current.json'),'LAB_STAGING':str(staging),'LAB_RESULTS':str(results)}
        compose=subprocess.run(['docker','compose','-f',str(ROOT/'compose.yaml'),'config','--format','json'],env=env,capture_output=True,text=True,timeout=30)
        write_json(out/'compose-config-check.json',{'returncode':compose.returncode,'stdout':compose.stdout,'stderr':compose.stderr})
        if compose.returncode: raise RuntimeError('Compose config invalid')
        for role,mounts in roles.items():
            name=unique_id('mlsc-'+role).lower()
            args=[engine,'create','--name',name,'--user',f'{os.getuid()}:{os.getgid()}','--read-only','--cap-drop','ALL','--security-opt','no-new-privileges','--network','none','--tmpfs','/tmp:rw,noexec,nosuid,size=64m,mode=1777']
            if engine=='podman': args+=['--userns','keep-id']
            for host,dest,mode in mounts: args+=['--volume',f'{host}:{dest}:{mode},z']
            try:
                command(args+['mlsc-lab:local',role],role+'-create')
                info=json.loads(command([engine,'inspect',name],role+'-inspect'))[0]
                actual={m['Destination']:m for m in info['Mounts'] if m['Type']=='bind'}
                assert set(actual)=={d for _,d,_ in mounts}
                for host,dest,mode in mounts:
                    assert actual[dest]['Source']==str(host)
                    assert bool(actual[dest]['RW'])==(mode=='rw')
                assert info['HostConfig']['Privileged'] is False
                assert info['Config']['User'] not in ('','0','0:0')
                assert info['HostConfig']['ReadonlyRootfs']
                assert info['HostConfig']['NetworkMode']=='none'
                assert 'ALL' in info['HostConfig']['CapDrop'] or 'all' in info['HostConfig']['CapDrop']
                assert any('no-new-privileges' in opt for opt in info['HostConfig']['SecurityOpt'])
                command([engine,'start','--attach',name],role+'-run',180)
                final=json.loads(command([engine,'inspect',name],role+'-completed'))[0]
                assert final['State']['ExitCode']==0
            finally:
                failed=sys.exc_info()[0] is not None
                try: remove_job(command,engine,name,role+'-remove')
                except Exception:
                    if not failed: raise  # Preserve the primary failure; cleanup has its own log.
        write_json(out/'status.json',{'status':'verified','engine':engine,'base_image':BASE,'base_id':base[0]['Id'],'image_id':image[0]['Id'],'scenarios':['E1','E2','E7'],'mount_restrictions_verified':True,'compose_config_validated':True,'compose_runtime_executed':False,'dependency_context_wheels':wheel_count,'dependency_context_verified_hashes':True,'build_source':build_source,'source_without_git':'code_commit=null; developmental; host training provenance preserved'})
        print(json.dumps({'status':'verified','engine':engine,'evidence':str(out)})); return 0
    except Exception as e:
        write_json(out/'status.json',{'status':'infrastructure_failure','engine':engine,'reason':str(e),'build_source':build_source}); print(json.dumps({'status':'infrastructure_failure','evidence':str(out),'reason':str(e)})); return 1
