"""Reconstruct generation-local completion while a sibling program ID remains observable."""
import argparse
import csv
import io
import json
from pathlib import Path
import sqlite3

from check_fixed_release import ART, FREEZE, canonical, digest, need, read, sha
from paper_evidence import REPORTS, checked_json

ROOT = ART/'results/final-custody-20261122-structural'
MANIFEST = ART/'records/final-custody-20261122/freeze.json'
INDEX_DIGEST = '6412857a4b07c6eb93633c05a28c8126d86253ebd2844a1bfc8bee8f2ebb34dc'


def audited(path, inventory):
    data = path.read_bytes()
    need(sha(data)==inventory[str(path.relative_to(ROOT))], 'structural evidence differs: '+str(path))
    return data


def stage(path, fact, contract, inventory):
    public=path/'evidence/public'
    get=lambda p: json.loads(audited(p,inventory))
    records=lambda p: list(map(json.loads,audited(p,inventory).splitlines()))
    out=get(path/'outcome.json')
    execution=out['result']
    bind=get(public/'binding.json')
    g=bind['generation']
    need(get(public/'task-contract.json')==contract and fact['contract_sha256']==execution['contract_sha256']==sha(canonical(contract['contract']))
         and fact['generation']==out['generation']==g and fact['stage']==execution['stage']==path.name
         and execution['binding']==bind and execution['retirement']=='sync' and execution['task_complete']
         and contract['contract']['stages'][path.name]['retirement_before_issue']=='fenced-handoff',
         'contract, synchronous launcher or generation differs')
    inventory_record=get(public/'programs.json')
    uid,cg=inventory_record['uid'],inventory_record['cgroup']
    ids={p['id'] for p in inventory_record['programs']}
    life=records(public/'lifecycle.jsonl')
    times={r['phase']:r['time_ns'] for r in life}
    need(ids and len(ids)==len(inventory_record['programs']) and all(
        (r['uid'],r['cgroup'],r['scope'])==(uid,cg,inventory_record['scope']) for r in life),'mixed kernel identities')
    retire, *more=records(public/'retirement.jsonl')
    need(all(r['status']=='absent' and r['scope']==inventory_record['scope'] and r['cgroup']==cg and r['uid']==uid
             and {c['id'] for c in r['checks']}==ids and all(c['errno']==2 for c in r['checks']) for r in (retire,*more)),
         'per-generation absence not established')
    prof=get(public/'retirement-profile.json')
    wait=get(public/'wait-observation.json')
    permit=get(public/'permit.json')
    sql=get(path/'sql-committed.json')
    commit,=(t[4] for t in sql['transitions'] if t[1:4]==[g,'commit','COMMITTED'])
    issued,=(r['time_ns'] for r in execution['timeline'] if r['event']=='permit')
    need(prof['pid']==wait['pid']==inventory_record['pid'] and prof['uid']==uid and wait['returncode']==0
         and permit==sql['task']['permit'] and permit['body']['binding']==sql['task']['binding']==bind
         and fact['retired_ns']==times['RETIRED'] and retire['begin_ns']<=prof['first_probe_ns']<=prof['absent_probe_ns']
         <=retire['time_ns']<=times['RETIRED']<=wait['returned_ns']<=issued<=commit
         and times['RUNNING']<times['STOPPING']<times['RETIRED'],
         'absence, wait, permit and actual receiver commit differ')
    raw_object=audited(path/'client/before-gc.tar',inventory)
    obj=sha(raw_object)
    need(audited(path/'client/after-gc.tar',inventory)==raw_object and len(raw_object)>0
         and obj==fact['object_sha256']==execution['object_sha256'], 'before/after downloaded objects differ')
    intervals=[]
    for phase in ('pre','post'):
        client=out[phase+'_gc_client']
        receipt=client['receipt']
        meta=receipt['metadata']
        need(client['returncode']==0 and client['argv'][2:4]==['-u','#1001'] and meta['generation']==g
             and meta['recipient']==bind['recipient'] and meta['status']=='COMMITTED' and meta['object_sha256']==obj
             and receipt['download_sha256']==obj and receipt['download_bytes']==len(raw_object)
             and receipt['begin_ns']<=receipt['end_ns'], 'independent recipient differs')
        intervals.append((receipt['begin_ns'],receipt['end_ns']))
    dbfile=path/'client/application-before/business.sqlite'
    audited(dbfile,inventory)
    db=sqlite3.connect(dbfile.resolve().as_uri()+'?mode=ro&immutable=1',uri=True)
    try:
        need(db.execute('SELECT generation,object_sha256 FROM ingestions').fetchall()==[(g,obj)],'business object or retry differs')
        balances=[list(r) for r in db.execute('SELECT account,invoice,invoice_cents,payment_cents,outstanding_cents,status '
                                              'FROM balances WHERE generation=? ORDER BY account,invoice',(g,))]
    finally:
        db.close()
    for phase,expected in [('pre','APPLIED'),('post','ALREADY_APPLIED')]:
        app=out[phase+'_gc_application']
        result=app['result']
        need(app['returncode']==0 and app['argv'][2:4]==['-u','#1001'] and result['generation']==g
             and result['object_sha256']==obj and result['status']==expected and result['business_rows']==balances
             and balances and result['retry']=='ALREADY_APPLIED','fresh posting or consumer retry differs')
    col=out['collected']
    after=out['post_gc_sql']
    need(col['generation']==g and col['status']=='COLLECTED' and col['state']=='COMMITTED' and col['online_task_removed']
         and after['generation']==g and after['task'] is None and after['business'] is None and not after['transitions']
         and commit<=intervals[0][0]<=intervals[0][1]<=out['gc_begin_ns']<=out['gc_end_ns']<=intervals[1][0]
         <=intervals[1][1]<=out['end_ns'], 'business collection or subsequent download differs')
    return {'stage':path.name,'generation':g,'uid':uid,'cgroup':cg,'scope':inventory_record['scope'],
            'program_ids':sorted(ids),'last_program_load_ns':max(p['load_time'] for p in inventory_record['programs']),
            'run_ns':times['RUNNING'],'stop_ns':times['STOPPING'],'retired_ns':times['RETIRED'],'wait_ns':wait['returned_ns'],
            'issue_ns':issued,'commit_ns':commit,'download_ns':intervals[0][1],'collection_ns':out['gc_end_ns'],
            'readback_ns':intervals[1][1],'end_after_posting_retry_ns':out['end_ns'],'object_sha256':obj,'business_rows':len(balances),
            'first_probe_ns':prof['first_probe_ns'],'last_present_probe_end_ns':prof['last_present_probe_ns'],
            'absent_probe_ns':prof['absent_probe_ns'],'total_probe_wall_ns':prof['probe_cpu_wall_ns']}


def verify():
    frozen=checked_json(MANIFEST,FREEZE)['files']
    for name in ('src/runner.c','build/ff-run','experiments/structural_round.py','services/application_consumer.py'):
        need(digest(ART/name)==frozen[name],'frozen evidence producer changed')
    official=checked_json(ART/REPORTS['structures'][0],REPORTS['structures'][1])
    inv=checked_json(ROOT/'evidence-hashes.json',INDEX_DIGEST)
    registered=json.loads(audited(ROOT/'plan.json',inv))
    profiles={w['id']:w for w in registered['workflows']}
    cases={c['case']:c for c in registered['schedule']}
    waves={(c['case'],tuple(wave)) for c in registered['schedule'] for wave in profiles[c['workflow']]['waves'] if len(wave)>1}
    need(waves=={(r['case'],tuple(r['wave'])) for r in official['parallel_waves']} and official['status']=='verified',
         'parallel cohort differs from the registered workflow shapes')
    facts={(r['case'],r['stage']):r['fact'] for r in official['rows']}
    rows=[]
    for case,names in sorted(waves):
        base=ROOT/case
        contract=json.loads(audited(base/'contract.json',inv))
        need(list(names) in contract['contract']['layout']['waves'] and len(names)==2,'pair was not approved as a parallel wave')
        a,b=sorted((stage(base/n,facts[case,n],contract,inv) for n in names),key=lambda r:r['retired_ns'])
        need(a['generation']!=b['generation'] and a['uid']!=b['uid'] and a['cgroup']!=b['cgroup'] and a['scope']==b['scope']
             and not set(a['program_ids']).intersection(b['program_ids']) and b['last_program_load_ns']<=a['retired_ns']
             and max(a['run_ns'],b['run_ns'])<min(a['stop_ns'],b['stop_ns']),'sibling execution identities or overlap differ')
        # The positive timestamp follows a sweep over the owned IDs. All sweeps together upper-bound the time occupied by that one sweep.
        need(0<b['total_probe_wall_ns'] and b['first_probe_ns']<=b['last_present_probe_end_ns']<b['absent_probe_ns'],
             'no positive sweep for the sibling')
        earliest=max(b['first_probe_ns'],b['last_present_probe_end_ns']-b['total_probe_wall_ns'])
        gap=earliest-a['end_after_posting_retry_ns']
        need(gap>0,'positive probe is not known to follow completion of the other branch')
        rows.append({'case':case,'entry':cases[case]['entry'],'policy':cases[case]['protection'],'early':a,'late':b,
                     'positive_probe_lower_bound_ns':earliest,'separation_lower_bound_ns':gap})
    need(len(rows)==8 and {(r['entry'],r['policy']) for r in rows}=={(e,p) for e in ('native','mcp') for p in ('full','static')},
         'incomplete structural cohort')
    return {'status':'verified','freeze_sha256':FREEZE,'verifier_sha256':digest(Path(__file__)),
            'inventory_sha256':INDEX_DIGEST,'structural_report_sha256':REPORTS['structures'][1],'waves':rows,
            'min_separation_lower_bound_ns':min(r['separation_lower_bound_ns'] for r in rows),
            'scope':'Retrospective ordering of two approved sibling stages with different UIDs under synchronous retirement. '
                    'Positive probe checks a member of the sibling inventory. Its exact individual syscall time and program ID are unobserved.'}


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--output',type=Path,required=True)
    a=p.parse_args()
    data=verify()
    with a.output.open('x') as stream:
        json.dump(data,stream,sort_keys=True,indent=2)
        stream.write('\n')
    print(len(data['waves']),'parallel waves verified')
