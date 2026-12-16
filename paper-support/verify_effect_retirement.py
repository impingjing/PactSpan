"""Check the frozen cooperative traces using the actual transport and RETIRED clocks.

The original verifier is preserved. It equated the observed removal of the
cgroup pathname with publication of the final RETIRED journal record. These
events can be observed in different orders. The corrected predicate compares
the start of HTTP transport with publication of the exact retirement record.
"""
import argparse
import hashlib
import json
from pathlib import Path
import sys
from tempfile import TemporaryDirectory

ART = Path(__file__).resolve().parents[1]/'artifacts'
sys.path.insert(0, str(ART/'experiments'))
import verify_effect_round as original
from contract_oracle import j, need
from paper_evidence import checked_json, FREEZE, MANIFEST


def digest(path):
    with path.open('rb') as stream:
        return hashlib.file_digest(stream, 'sha256').hexdigest()


def unchanged_cases(base, plan, cases):
    """Give the original oracle the registered rows outside the disputed scenario."""
    with TemporaryDirectory() as temp:
        view = Path(temp)
        for row in cases:
            (view/row['target']).symlink_to((base/row['target']).resolve(), target_is_directory=True)
        (view/'report.json').write_text(json.dumps({'source_unchanged': True, 'rows':cases}))
        (view/'plan.json').write_text(json.dumps({**plan, 'schedule':[row['case'] for row in cases]}))
        return original.verify(view)['rows']


def exact_case(base, row):
    case = row['case']
    target = base/row['target']
    evidence = target/'evidence'
    phase = evidence/'public'
    need('error' not in row and row['recovery']['result']=='ABORTED' and
         row['collection']['status']=='COLLECTED','incomplete canceled task')
    observed = original.effects(evidence,target/'control',complete=False)
    need(row['recovery']['effects']==observed['custody'],'recovery changed request custody')
    for name in ('before_gc','after_gc'):
        read=row[name]
        need(read['returncode']==0 and read['receipt']['metadata']['status']=='ABORTED' and
             read['receipt']['download_bytes']==0,'canceled client read differs')
    need(not (target/'client/before.tar').read_bytes() and not (target/'client/after.tar').read_bytes(),
         'canceled client actually received bytes')
    ops=observed['operations']
    need(len(ops)==1 and ops[0]['kind']=='service.apply' and ops[0]['outcome']=='RECEIVED','different admitted operation')
    accepted,=list((phase/'effects').glob('*.accepted.json'))
    gate=j(accepted)
    done=j(accepted.with_name(accepted.name.replace('.accepted.','.done.')))
    absence=j(target/'retired-before-transport.json')
    retired=j(phase/'retirement-handoff.json')
    last=json.loads((phase/'lifecycle.jsonl').read_text().splitlines()[-1])
    need(absence['cgroup_absent'] and absence['gate']==gate and absence['pid']==last['pid'] and
         absence['generation']==gate['binding']['generation'], 'pathname observation belongs to another operation')
    need(last['phase']=='RETIRED' and retired['retired']==last and retired['binding']==gate['binding'] and
         gate['source']['cgroup']==last['cgroup'],'exact journal/retirement binding differs')
    healthy=[r for r in j(evidence/'health-receipts.json') if r['status']=='ok']
    need(len(healthy)==1,'missing exact service reply')
    health=healthy[0]
    need(health['expected_cgroup']==gate['source']['cgroup'] and health['actual_tls'] and
         health['actual_parser']['returncode']==0 and health['generation']==absence['generation'],
         'late successful request lacks its original caller and TLS observation')
    times={'accepted_ns':gate['accepted_ns'],'cgroup_absence_observed_ns':absence['retired_ns'],
           'journal_retired_ns':last['time_ns'],'transport_begin_ns':done['transport_begin_ns'],
           'health_begin_ns':health['begin_ns'],'health_end_ns':health['end_ns'],'received_ns':done['finished_ns']}
    need(times['accepted_ns']<times['cgroup_absence_observed_ns']<=times['transport_begin_ns'],
         'transport did not follow the observed disappearance of the original cgroup')
    need(times['accepted_ns']<times['journal_retired_ns']<times['transport_begin_ns']<=times['health_begin_ns']
         <=times['health_end_ns']<=times['received_ns'],'original request did not span exact retirement')
    return {'case':case,'actual_business':'ABORTED',**observed,
            'clocks':times,'cgroup_observation_preceded_retired':times['cgroup_absence_observed_ns']<times['journal_retired_ns']}


def verify(base, orchestration):
    frozen=checked_json(MANIFEST,FREEZE)['files']
    original_file=ART/'experiments/verify_effect_round.py'
    need(digest(original_file)==frozen['experiments/verify_effect_round.py'],'original oracle changed')
    status=j(orchestration/'effects-oracle-status.json')
    original_log=orchestration/'effects-oracle.log'
    need(status['returncode']==1 and status['freeze_sha256']==FREEZE and
         original_log.read_text().splitlines()[-1]=='ValueError: health request was not held across exact native retirement',
         'unexpected original oracle status or failure')
    report=j(base/'report.json');plan=j(base/'plan.json')
    registered=j(ART/'records/final-lifecycle-plan.json')
    expected={(s,'full',e) for s in registered['effect_scenarios'] for e in registered['entries']}
    cases=plan['schedule']
    need(report['source_unchanged'] and [r['case'] for r in report['rows']]==cases,'schedule differs')
    need(len(cases)==len(expected) and {(c['scenario'],c['protection'],c['entry']) for c in cases}==expected,
         'unexpected schedule coverage')
    others=[r for r in report['rows'] if r['case']['scenario']!='cancel_health_after_retire']
    revised=[r for r in report['rows'] if r['case']['scenario']=='cancel_health_after_retire']
    checked=unchanged_cases(base,plan,others)+[exact_case(base,r) for r in revised]
    indexed={tuple(r['case'][k] for k in ('scenario','protection','entry')):r for r in checked}
    need(set(indexed)==expected,'missing checked case')
    raw={str(p.relative_to(base)):digest(p) for row in report['rows'] for p in (base/row['target']).rglob('*') if p.is_file()}
    for name in ('plan.json','report.json'):
        raw[name]=digest(base/name)
    return {'status':'verified','freeze_sha256':FREEZE,'cases':len(checked),'rows':[indexed[tuple(c[k] for k in
            ('scenario','protection','entry'))] for c in cases], 'raw_files_sha256':raw,
            'unchanged_cases':len(others),'corrected_cases':len(revised),
            'original_oracle':{'path':str(original_file.relative_to(ART)),'sha256':digest(original_file),
                               'status_path':str((orchestration/'effects-oracle-status.json').relative_to(ART)),
                               'exit_status':status['returncode'],'log_sha256':digest(original_log)},
            'verifier_path':'paper-support/verify_effect_retirement.py','verifier_sha256':digest(Path(__file__))}


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('base',type=Path)
    parser.add_argument('--orchestration',type=Path,required=True)
    parser.add_argument('--output',type=Path,required=True)
    args=parser.parse_args()
    result=verify(args.base.resolve(),args.orchestration.resolve())
    with args.output.open('x') as stream:
        json.dump(result,stream,indent=2);stream.write('\n')
    print(json.dumps({k:result[k] for k in ('status','cases','unchanged_cases','corrected_cases','verifier_sha256')}))
