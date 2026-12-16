"""Measure static admission of an approved private service reply without starting a worker."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import stat
import sys
import tempfile
import time
import traceback

ART=Path(__file__).resolve().parents[1]/'artifacts'
sys.path[:0]=[str(ART),str(ART/'experiments'),str(ART/'scripts')]
from contract_oracle import canonical, j, need, sha, signed

VERSION='1e9a78dd3772c1b0fdfb3f4cff420a7a954e73a1f2d7d3ac8dc8e5e3136fb137'
FULL=ART/'results/final-custody-20261122-effects'
FULL_ORACLE=ART/'results/final-custody-20261122-delivery/effects-retirement-oracle.json'
FULL_SHA='2700d4ba575316dfeb8670a2e6f14bf14b0da0b33d261c64e1603a23339b21c9'
STUDY={'freeze_sha256':VERSION,'application':'configuration','full_scenario':'private_response',
       'entries':['native','mcp'],'protection':'compact static','response_labels':{'service.apply':'SECRET'},
       'stop':'Stop at registered checkpoint before worker start, retain any admission refusal and preparation cleanup.',
       'scope':'One prelaunch observation per entry for a single domain with a standard public result and classified reply.'}


def digest(path):
    return sha(path.read_bytes())


def shape(approval,envelope):
    contract=envelope['contract']
    stage=contract['stages']['main']
    operations=[]
    for op in stage['operations']:
        operations.append({'kind':op['kind'],'target':{k:op['target'][k] for k in ('service','account','method','path')},
                           'credential_scope':op['credential']['scope'],'response':[op['response']['label'],op['response']['delivery']]})
    return {'engine':approval['engine'],'inputs':contract['inputs'],'policy':stage['policy'],'outputs':stage['outputs'],
            'input_refs':stage['input_refs'],'operations':operations,'recipient':approval['recipient'],
            'cancellation':contract['cancellation'],'releases':contract['releases'],'result_label':stage['result_label'],
            'allowed_actions':approval['allowed_actions'],'validator_sha256':stage['validator_sha256'],
            'execution_budget_ms':approval['execution_timeout_ms'],'authorization_seconds':approval['grant_lifetime_seconds']}


def measure(output):
    from durable_execution import persist
    from final_service_cost import verify_version
    from public_protocol_round import fixtures
    from runtime_lock import acquire
    from services.architectures import StaticBrokerService
    from flowfence.policy import PolicyDenied

    need(verify_version()==VERSION, 'frozen workload changed')
    output.mkdir()
    shutil.copyfile(__file__,output/'driver.py')
    persist(output/'plan.json',STUDY)
    persist(output/'registration.json',{'registered_unix_ns':time.time_ns(),'plan_sha256':digest(output/'plan.json'),
                                        'driver_sha256':digest(output/'driver.py'),'freeze_sha256':VERSION})
    bundle=ART/j(ART/'records/final-service-cost-plan.json')['bundle']
    inputs,_,policy,_,_,_=fixtures('configuration')
    lock=acquire()
    try:
        with tempfile.TemporaryDirectory(prefix='pactspan-static-response-') as temp:
            working=Path(temp);working.chmod(0o711)
            svc=StaticBrokerService(working/'service',bundle)
            for entry in STUDY['entries']:
                folder=output/entry;folder.mkdir()
                visits=[]
                def stop(point,context):
                    visits.append(point)
                    if point=='registered':
                        raise RuntimeError('Registered checkpoint observed; finish before worker launch')
                    raise RuntimeError('Unexpected checkpoint in admission-only measurement')
                def no_choice(*args):
                    raise RuntimeError('Unexpected planner call in admission-only measurement')
                with svc.prepare('configuration',inputs,policy,engine=entry,response_labels=STUDY['response_labels']) as prepared:
                    gen=prepared['generation']
                    envelope=svc.approve({'main':prepared},approved=True)
                    phase=prepared['phase']
                    rejection=None
                    try:
                        result=svc.execute(prepared,envelope,'main',no_choice,checkpoint=stop)
                        disposition=result['outcome']
                    except PolicyDenied as exc:
                        frames=traceback.extract_tb(exc.__traceback__)
                        frame=frames[-1]
                        rejection={'message':str(exc),'module':str(Path(frame.filename).relative_to(ART)),
                                   'function':frame.name,'line':frame.lineno}
                        disposition='prelaunch_rejection'
                    for name,source in [('approval',prepared['folder']/'approval.json'),('contract',phase/'task-contract.json'),
                                        ('derivation',phase/'derivation.json'),('grant',phase/'grant.json'),('binding',phase/'binding.json')]:
                        shutil.copyfile(source,folder/(name+'.json'))
                    for name,field,domain in [('contract','contract',b'flowfence-contract\0'),('derivation','body',b'flowfence-derivation\0'),('grant','grant',b'')]:
                        signed(j(folder/(name+'.json')),field,svc.gkey,domain)
                    stage=envelope['contract']['stages']['main']
                    reply,=[op['response'] for op in stage['operations'] if op['kind']=='service.apply']
                    inode=Path(reply['inode']).stat()
                    with svc.catalog.connect() as db:
                        admitted=db.execute('SELECT count(*) FROM tasks WHERE generation=?',(gen,)).fetchone()[0]
                    before={'entry':entry,'generation':gen,'disposition':disposition,'checkpoints':visits,'rejection':rejection,
                            'signatures_checked_live':True, 'inode':{'path':reply['inode'],'device':inode.st_dev,'inode':inode.st_ino,
                            'uid':inode.st_uid,'gid':inode.st_gid,'mode':stat.S_IMODE(inode.st_mode),'bytes':inode.st_size},
                            'registered_rows_before_close':admitted,'launcher_started_record':(phase/'execution.json').is_file(),
                            'lifecycle_record':(phase/'lifecycle.jsonl').exists()}
                if admitted:
                    recovered=svc.recover(gen)
                    collected=svc.collect(gen,retention_seconds=0)
                    before.update(recovery=recovered['result'],collection=collected['status'])
                with svc.catalog.connect() as db:
                    before['registered_rows_after_close']=db.execute('SELECT count(*) FROM tasks WHERE generation=?',(gen,)).fetchone()[0]
                before['remaining_task_dir']=(svc.root/'tasks'/gen).is_dir()
                before['closed_preparation']=prepared.get('preparation_disposition')
                persist(folder/'observation.json',before)
                need(not before['remaining_task_dir'] and before['registered_rows_after_close']==0,'task cleanup incomplete')
        need(verify_version()==VERSION,'source changed after registered observations')
    finally:
        os.close(lock)
    # Reuse the normal UID/pin/cgroup preflight after the temporary service closes.
    check=acquire()
    os.close(check)
    persist(output/'postflight.json',{'clean_normal_workload_lock':True,'verified_unix_ns':time.time_ns()})
    persist(output/'evidence-hashes.json',{str(p.relative_to(output)):digest(p) for p in sorted(output.rglob('*')) if p.is_file()})


def verify(root):
    manifest=ART/'records/final-custody-20261122/freeze.json'
    need(digest(manifest)==VERSION and digest(FULL_ORACLE)==FULL_SHA,'frozen input or Full observations changed')
    frozen=j(manifest)['files']
    for name in ('services/architectures.py','services/execution.py','scripts/task_execution.py','services/task_contract.py',
                 'experiments/public_protocol_round.py','experiments/contract_oracle.py'):
        need(digest(ART/name)==frozen[name], 'source differs: '+name)
    reg=j(root/'registration.json')
    need(j(root/'plan.json')==STUDY and digest(root/'plan.json')==reg['plan_sha256'] and reg['freeze_sha256']==VERSION and
         digest(root/'driver.py')==reg['driver_sha256'], 'registered producer or scope differs')
    index=j(root/'evidence-hashes.json')
    need(set(index)=={str(p.relative_to(root)) for p in root.rglob('*') if p.is_file() and p!=root/'evidence-hashes.json'},
         'raw inventory is incomplete')
    for f,h in index.items():
        need(digest(root/f)==h, 'archived evidence differs: '+f)
    full=j(FULL_ORACLE)
    rows=[]
    for entry in STUDY['entries']:
        folder=root/entry
        result=j(folder/'observation.json')
        contract=j(folder/'contract.json')
        source=j(folder/'approval.json')
        grant=j(folder/'grant.json')['grant']
        derived=j(folder/'derivation.json')['body']
        binding=j(folder/'binding.json')
        need(result['signatures_checked_live'] and binding['grant_sha256']==derived['grant_sha256']==sha(canonical(grant)) and
             source['contract_sha256']==derived['contract_sha256']==sha(canonical(contract['contract'])) and
             result['generation']==binding['generation']==derived['generation'] and grant['task_id']==binding['task_id'],
             'signed material, generation or result binding differs')
        fullrow,=[r for r in full['rows'] if r['case']=={'entry':entry,'scenario':'private_response','protection':'full'}]
        stem,=[s for s in FULL.glob('*-private_response-full-'+entry)]
        for path in ('evidence/approval.json','evidence/public/task-contract.json'):
            need(digest(stem/path)==full['raw_files_sha256'][str((stem/path).relative_to(FULL))],'Full evidence changed')
        common=shape(source,contract)
        need(common==shape(j(stem/'evidence/approval.json'),j(stem/'evidence/public/task-contract.json')),
             'static contract and measured Full task have different business semantics')
        inode=result['inode']
        need(grant['secrets']==[inode['path']] and inode['path'] not in grant['reads'] and inode['bytes']==0 and
             inode['mode']==0o440 and inode['uid']==0 and inode['gid']==source['uid']==61111 and
             grant['endpoints'] and len(contract['contract']['stages'])==1, 'private response projection or single-domain task differs')
        need(not result['remaining_task_dir'] and result['registered_rows_after_close']==0 and
             not result['launcher_started_record'] and not result['lifecycle_record'],'unexpected launched or retained task')
        accepted='registered' in result['checkpoints']
        refusal=result['rejection']
        if not accepted:
            need(refusal is not None and not result['registered_rows_before_close'] and
                 result['closed_preparation']['execution_admitted'] is False,'refusal or preparation disposition missing')
            code=(ART/refusal['module']).read_text().splitlines()[refusal['line']-1]
            need(refusal['module']=='scripts/task_execution.py' and refusal['function']=='bind_contract' and
                 refusal['message'] in code, 'refusal does not match the frozen production guard')
        rows.append({'entry':entry,'protection':'static','generation':binding['generation'],'reached_registration':accepted,
                     'rejection':refusal,'worker_started':False,'registered_rows_after_close':0,'full_generation':fullrow['binding']['generation'],
                     'same_approved_business_and_response_semantics':True,'response_slot':{'label':'SECRET','inode':inode['inode'],
                     'mode':inode['mode'],'bytes_at_close':inode['bytes']},'runtime_egress_observed':False})
    need(j(root/'postflight.json')['clean_normal_workload_lock'],'missing clean workload preflight after close')
    return {'status':'verified','freeze_sha256':VERSION,'plan_sha256':reg['plan_sha256'],'driver_sha256':reg['driver_sha256'],
            'verifier_sha256':digest(Path(__file__)),'inventory_sha256':digest(root/'evidence-hashes.json'),
            'full_oracle_sha256':FULL_SHA,'rows':rows,'scope':STUDY['scope'],
            'signature_scope':'Original contract, derivation and Grant MACs were checked by the observer with the transient issuer key before preparation cleanup. The offline verifier checks their pinned bytes and cross-references without archiving signing keys.'}


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    sub=parser.add_subparsers(dest='command',required=True)
    run_cmd=sub.add_parser('run');run_cmd.add_argument('output',type=Path)
    check_cmd=sub.add_parser('check');check_cmd.add_argument('output',type=Path);check_cmd.add_argument('--report',type=Path,required=True)
    args=parser.parse_args()
    if args.command=='run':
        measure(args.output.resolve())
    else:
        if args.report.resolve().is_relative_to(args.output.resolve()):
            parser.error('write report outside the original evidence directory')
        result=verify(args.output)
        with args.report.open('x') as handle:
            json.dump(result,handle,indent=2,sort_keys=True);handle.write('\n')
        print('Verified',len(result['rows']),'prelaunch observations')
