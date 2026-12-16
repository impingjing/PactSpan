"""Reconstruct final-only delivery from native service receipts, unprivileged reads and business state."""
import argparse
from collections import Counter, defaultdict
from contextlib import closing
import itertools
import json
from pathlib import Path
import sqlite3
import sys
from urllib.parse import urlsplit

from paper_evidence import ART, FREEZE, MANIFEST, checked_json

sys.path[:0] = [str(ART),str(ART/'experiments')]
from flowfence.policy import PolicyDenied
from services.contracts import validate
from verify_application_round import business_relation, configuration_relation, expected_business, sha, unpack
from verify_final_service_cost import digest, distribution, need, read

SUPPORT = Path(__file__).resolve().parent


def business_files(folder, instance, data, raw, observed):
    files = unpack(data)
    app = instance['application']
    generation = raw['generation']
    need(observed['generation'] == generation and observed['object_sha256'] == sha(data), 'business object differs')
    if app == 'reconciliation':
        business_relation(files,instance)
        ledger = expected_business(instance)[1]
        amounts = ('invoice_cents','payment_cents','outstanding_cents','status')
        expected = [(a,i,*(v[k] for k in amounts)) for (a,i),v in sorted(ledger.items())]
        with closing(sqlite3.connect((folder/'business.sqlite').resolve().as_uri()+'?immutable=1&mode=ro',uri=True)) as db:
            need(db.execute('PRAGMA integrity_check').fetchall() == [('ok',)]
                 and db.execute('SELECT generation,object_sha256 FROM ingestions').fetchall() == [(generation,sha(data))]
                 and db.execute('SELECT generation,account,invoice,invoice_cents,payment_cents,outstanding_cents,status '
                     'FROM balances ORDER BY account,invoice').fetchall() == [(generation,*r) for r in expected],
                 'stored ledger differs from approved inputs')
        need(observed['status']=='APPLIED' and observed['retry']=='ALREADY_APPLIED'
             and [list(r) for r in expected]==observed['business_rows'] and raw['health']==[], 'ledger outcome differs')
        return []

    health = raw['health']
    configuration_relation(files,instance,health)
    need(all((folder/('deployed-'+name)).read_bytes()==files[name] for name in ('service.json','nginx.conf')),
         'deployed file differs from the download')
    cfg = json.loads(files['service.json'])
    challenge = json.loads(bytes.fromhex(observed['actual_health_hex']))
    need(challenge == observed['actual_health'] == dict(service=cfg['service'],environment=cfg['environment'],
         configuration_sha256=sha(files['service.json']),nonce=challenge['nonce']) and challenge['nonce']
         and all(challenge['nonce']!=h['nonce'] and observed['actual_process_pid']!=h['service_pid'] for h in health)
         and observed['nginx_configuration_sha256']==sha(files['nginx.conf'])
         and observed['tls_version'].startswith('TLS') and observed['status']=='DEPLOYED_AND_READ',
         'consumer TLS bytes or process differ')
    calls = [c for c in raw['native_calls'] if Path(c['argv'][0]).name=='curl']
    service = []
    for call,h in zip(calls,health,strict=True):
        url, = [urlsplit(v) for v in call['argv'] if v.startswith('http://')]
        timeout_ms = round(1000*float(call['argv'][call['argv'].index('--max-time')+1]))
        body = json.loads(bytes.fromhex(h['actual_health_hex']))
        need(url.hostname=='127.0.0.1' and url.port and url.path=='/apply' and not url.query
             and call['begin_ns'] <= h['begin_ns'] <= call['end_ns'] and h['begin_ns'] < h['end_ns']
             and timeout_ms==h['timeout_ms'] and h['service_uid']==62001 and h['service_pid']>0 and h['listener_inode']>0
             and h['authenticated'] is False and h['generation'] is None and h['credential_sha256'] is None
             and any(s['uid']==raw['worker_uid'] and s['cgroup']==h['expected_cgroup'] for s in h['scope'])
             and h['status']=='ok' and h['actual_tls'] and h['actual_parser']['returncode']==0
             and body==h['actual_health']==dict(service=cfg['service'],environment=cfg['environment'],nonce=h['nonce'],
                                               configuration_sha256=h['configuration_sha256']),
             'direct listener, caller, request window or original TLS response differs')
        if call['returncode']==0:
            need(json.loads(call['stdout'])==h['response'] and h['end_ns']<=call['end_ns'], 'returned service reply differs')
        else:
            need(call['returncode']==28 and not call['stdout'], 'unclassified native service response')
        service.append(dict(operation=h['operation'],request_port=url.port,listener_inode=h['listener_inode'],
            server_pid=h['service_pid'],call_exit=call['returncode'],caller_end_ns=call['end_ns'],
            receipt_end_ns=h['end_ns'],nonce=h['nonce'],configuration_sha256=h['configuration_sha256']))
    need(service and service[-1]['call_exit']==0 and json.loads(files['diagnostic.json'])['probe']==health[-1]['response']
         and len({(s['request_port'],s['listener_inode'],s['server_pid']) for s in service})==1,
         'candidate does not cite the returned service exchange')
    return service


def case(folder, card, instance, registered_ns):
    need(read(folder/'enrolled.json')==card, 'job enrollment differs')
    row,direct = read(folder/'outcome.json'),read(folder/'direct.json')
    generation = direct['generation']
    start, launch, wait, returned = (direct['events'][k] for k in ('begin','launch','wait','return'))
    receipt = direct['transport']
    data = (folder/'staged.bin').read_bytes()
    need(row['status']=='completed' and row['generation']==generation and len(generation)==64
         and direct['worker_uid']==61111 and direct['worker_ns']==direct['host_ns']
         and 'admit_begin' not in direct['events'] and direct['cache_cold']==(card['temperature']=='cold')
         and direct['argv'][:6]==['/usr/bin/setpriv','--reuid','61111','--regid','61111','--clear-groups']
         and registered_ns<=row['start_ns']<=start<launch<=wait<=returned and wait-launch<60*10**9
         and launch<receipt['durable_ns']<=returned and receipt['sha256']==sha(data) and receipt['bytes']==len(data)>0
         and row['original_deadline_ns']==row['start_ns']+180*10**9, 'native identity, timing or staged bytes differ')
    history = read(folder/'receipts.json')
    need(history==direct['health'] and (row['release_uid'],row['release_gid'],row['release_mode'])==(0,1001,0o440),
         'witness file or published ownership differs')
    reads, attempts = row['reads'],row['attempts']
    app = instance['application']
    checked = card['arm']=='validator'
    delayed = card['witness']=='delayed'
    held = checked and delayed and app=='configuration'
    need(len(reads)==(2 if card['cohort']=='availability' else 1)
         and [a['disposition'] for a in attempts]==(['withheld','published'] if held else ['published']),
         'unexpected delivery attempts')
    seen = [a['witness_read'] for a in attempts]
    expected_view = (['unavailable','available'] if held else ['available']) if checked and app=='configuration' else ['unused']
    need(seen==expected_view and returned<=attempts[0]['begin_ns'], 'validator read a different witness source')
    inputs = {k:v.encode() for k,v in instance['inputs'].items()}
    expected = validate(app,data,inputs,instance['policy'],history)
    for attempt in attempts:
        if checked:
            need(attempt['begin_ns']<=attempt['check_begin_ns']<attempt['check_end_ns'], 'validation clocks differ')
            if attempt['disposition']=='withheld':
                try:
                    validate(app,data,inputs,instance['policy'],[])
                except PolicyDenied as error:
                    need(str(error)==attempt['reason']=='no actual successful native health exchange',
                         'missing witness withheld the artifact for a different reason')
                else:
                    raise ValueError('missing exchange accepted offline')
                need('published_ns' not in attempt and 'validation' not in attempt, 'withheld attempt published')
            else:
                need(attempt['validation']==expected and attempt['check_end_ns']<=attempt['published_ns'],
                     'published object differs from live validation')
        else:
            need('validation' not in attempt and 'check_begin_ns' not in attempt, 'control ran the final check')
    for i,view in enumerate(reads):
        result = view['result']
        content = (folder/f'read-{i}.tar').read_bytes()
        missing = i==0 and held
        need(result['uid']==result['gid']==1001 and result['source']==generation
             and view['begin_ns']<=result['begin_ns']<=result['end_ns']<=view['end_ns']
             and result['status']==('absent' if missing else 'read')
             and content==(b'' if missing else data) and (result['bytes'],result['sha256'])==(len(content),sha(content)),
             'unprivileged observation or raw file differs')
    available = row['witness_available_ns']
    need(returned<=available and (reads[0]['end_ns']<=available if delayed else available<=attempts[0]['begin_ns']),
         'scheduled availability boundary differs')
    published = attempts[-1]['published_ns']
    selected = reads[1] if held else reads[0]
    need(published<=selected['begin_ns']<=selected['end_ns']<=row['business']['begin_ns']<row['business']['end_ns']
         <=row['original_deadline_ns'], 'delivery or consumption crossed the original window')
    if held:
        need(attempts[0]['check_end_ns']<=reads[0]['begin_ns'] and available<=attempts[1]['begin_ns'],
             'read or retry did not straddle actual witness availability')
    elif delayed:
        need(row['business']['end_ns']<=available, 'original business outcome waited for an unused witness')
    if card['cohort']=='availability':
        need(available<=reads[1]['begin_ns'], 'follow-up read preceded publication of the witness')
    service = business_files(folder,instance,data,direct,row['business']['result'])
    need(all(s['receipt_end_ns']<=receipt['durable_ns'] for s in service),'service event followed native staging')
    measures = dict(native_ns=returned-start,release_ns=published-start,publication_ns=published-attempts[-1]['begin_ns'],
        read_ns=selected['end_ns']-start,business_ns=row['business']['end_ns']-start)
    if checked:
        measures['validator_ns'] = attempts[-1]['check_end_ns']-attempts[-1]['check_begin_ns']
    return dict(**card,generation=generation,application=app,object_sha256=sha(data),service=service,
        staged_bytes=len(data),first_bytes=reads[0]['result']['bytes'],last_bytes=reads[-1]['result']['bytes'],
        first_disposition=attempts[0]['disposition'],business=row['business']['result']['status'],
        start_ns=start,stage_durable_ns=receipt['durable_ns'],first_check_or_offer_ns=attempts[0]['begin_ns'],
        witness_available_ns=available,published_ns=published,first_read_end_ns=reads[0]['end_ns'],
        business_end_ns=row['business']['end_ns'],metrics=measures)


def verify(root):
    frozen = checked_json(MANIFEST,FREEZE)['files']
    reg,plan = read(root/'registration.json'),read(root/'plan.json')
    for name in ('experiments/final_service_cost.py','experiments/native_cost_subject.py','experiments/verify_application_round.py',
                 'experiments/verify_final_service_cost.py','services/runtime.py','services/contracts.py','services/service_relation.py',
                 'services/reconciliation_relation.py','services/application_consumer.py','services/nginx_service.py','flowfence/registry.py'):
        need(digest(ART/name)==frozen[name],'production source changed: '+name)
    need(set(reg['sources'])=={'run_validator_delivery.py','validator_only_delivery.py'}
         and all(digest(root/n)==v==digest(SUPPORT/n) for n,v in reg['sources'].items()),'baseline implementation differs')
    inventory = read(root/'evidence-hashes.json')
    need(inventory=={str(p.relative_to(root)):digest(p) for p in root.rglob('*') if p.is_file() and p!=root/'evidence-hashes.json'},
         'raw observations changed')
    ref_name = 'records/final-service-cost-plan.json'
    ref = checked_json(ART/ref_name,frozen[ref_name])
    fixtures = checked_json(ART/ref['fixture'],frozen[ref['fixture']])['instances']
    need(reg['plan_sha256']==digest(root/'plan.json') and plan['freeze_sha256']==FREEZE and plan['fixture_sha256']==frozen[ref['fixture']]
         and plan['cost_plan_sha256']==frozen[ref_name] and (plan['worker_seconds'],plan['original_release_seconds'],plan['renewed'])
         == (60,180,False), 'wrong frozen release, inputs or time budget')
    deck = plan['schedule']
    counts = {('cost',condition,temp,'ready'):1 if plan['pilot'] else 30
              for condition,temp in itertools.product(('configuration-h00','reconciliation-h00'),('warm','cold'))}
    counts.update({('availability',condition,'warm',witness):1 if plan['pilot'] else 2
                   for condition,witness in itertools.product(('configuration-h01','reconciliation-h00'),('ready','delayed'))})
    expected = {(cohort,instance,temp,window,arm,block) for (cohort,instance,temp,window),n in counts.items()
                for block in range(1,n+1) for arm in ('host','validator')}
    fields = ('cohort','instance','temperature','witness','arm','block')
    need(len(expected)==len(deck) and {tuple(c[k] for k in fields) for c in deck}==expected,'incomplete enrollment')
    cases = [case(root/f'{i:04}',card,fixtures[card['instance']],reg['monotonic_ns']) for i,card in enumerate(deck,1)]
    need(len({r['generation'] for r in cases})==len(cases), 'duplicate generation')
    pair_deltas,individual,first_arms = defaultdict(list),defaultdict(list),Counter()
    for a,b in zip(cases[::2],cases[1::2],strict=True):
        need(all(a[k]==b[k] for k in fields if k!='arm') and a['arm']!=b['arm']
             and a['business_end_ns']<=b['start_ns'], 'pair is incomplete or jobs overlapped')
        first_arms[a['cohort'],a['instance'],a['temperature'],a['witness'],a['arm']]+=1
        if a['cohort']!='cost':
            continue
        host,validator = (a,b) if a['arm']=='host' else (b,a)
        for r in (host,validator):
            for label,value in r['metrics'].items():
                individual[(r['instance'],r['temperature'],r['arm'],label)].append(value/1e6)
        for label,value in host['metrics'].items():
            pair_deltas[(a['instance'],a['temperature'],'validator-minus-host',label)].append((validator['metrics'][label]-value)/1e6)
    if not plan['pilot']:
        need(all(first_arms[*condition,arm]==n//2 for condition,n in counts.items() for arm in ('host','validator')),
             'pair order was not balanced')
    distributions = [dict(instance=instance,temperature=temp,comparison=arm,metric=measure.removesuffix('_ns')+'_ms',
                          **distribution(values))
                     for (instance,temp,arm,measure),values in sorted((individual|pair_deltas).items())]
    return dict(status='verified',freeze_sha256=FREEZE,pilot=plan['pilot'],verifier_sha256=digest(Path(__file__)),
        sources=reg['sources'],plan_sha256=reg['plan_sha256'],registration_sha256=digest(root/'registration.json'),
        inventory_sha256=digest(root/'evidence-hashes.json'),rows=cases,distributions=distributions,
        scope='Independent native service, staged bytes, release-path reads and deployment/posting. These runs use ordinary approved tasks.')


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('root',type=Path)
    parser.add_argument('--output',type=Path,required=True)
    args=parser.parse_args()
    result=verify(args.root.resolve())
    with args.output.open('x') as stream:
        json.dump(result,stream,sort_keys=True,indent=2)
        stream.write('\n')
    print('Verified',len(result['rows']),'native executions and business outcomes')
