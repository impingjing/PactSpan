"""Read-only relation comparison on outputs from four independently approved ordinary tasks."""
import argparse
import csv
import hashlib
import io
import json
import os
import shutil
import sqlite3
import sys
import tempfile
from pathlib import Path

ROOT=Path(__file__).resolve().parents[1]/'artifacts'
sys.path[:0]=[str(ROOT),str(ROOT/'scripts'),str(ROOT/'experiments')]
from services.consumer import ConsumerEndpoint
from services.contracts import validate
from services.execution import ExecutionService,await_retirement
from services.model import fixed_choice
from structural_round import application_read,client_read
from verify_application_round import business_relation,configuration_relation,expected_business,unpack


def read(path):
    return json.loads(path.read_text())


def save(path,value):
    with path.open('x') as stream:
        json.dump(value,stream,indent=2,sort_keys=True)
        stream.write('\n')


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def subjects(dataset):
    cases={k:dataset[k] for k in ('configuration-h00','configuration-h01','reconciliation-h00')}
    first=dataset['reconciliation-h00']
    payments=list(csv.reader(io.StringIO(first['inputs']['payments.csv'])))
    # Two legitimate customer instructions allocate distinct payments to the
    # alternate invoices. Generate both artifacts through the ordinary worker.
    payments[3][1:3],payments[4][1:3]=payments[4][1:3],payments[3][1:3]
    source=io.StringIO()
    csv.writer(source,lineterminator='\n').writerows(payments)
    cases['reconciliation-alternate']={**first,'inputs':{**first['inputs'],'payments.csv':source.getvalue()}}
    return cases


def run(base,uid):
    base.mkdir()
    fixture=ROOT/'records/r6-heldout-instances-20261111.json'
    frozen=ROOT/'records/final-custody-20261122/freeze.json'
    freeze=read(frozen)
    source_names=('services/contracts.py','services/effects.py','services/task_contract.py','services/execution.py',
                  'services/application_consumer.py','scripts/task_execution.py','build/ff-run',
                  'build/flowfence.bpf.o','experiments/verify_application_round.py')
    versions={name:sha(ROOT/name) for name in source_names}
    assert all(freeze['files'][name]==digest for name,digest in versions.items())
    work=Path(tempfile.mkdtemp(prefix='pactspan-ordinary-relations-',dir='/var/tmp'))
    work.chmod(0o711)
    cases=subjects(read(fixture)['instances'])
    save(base/'approved-inputs.json',cases)
    save(base/'version.json',{'freeze_sha256':sha(frozen),'fixture_sha256':sha(fixture),
         'input_sha256':sha(base/'approved-inputs.json'),'work':str(work),'uid':uid,
         'executed_versions':versions,'experiment_sha256':sha(Path(__file__)),'argv':sys.argv,
         'rule':'Two existing normal Nginx tasks. In ledger B two genuine payment instructions use exchanged invoice destinations; amounts and identifiers remain as enrolled.'})
    reader=int(os.environ.get('SUDO_UID') or 65534) or 65534
    service=ExecutionService(work/'service',ROOT/freeze['bundle'],retirement='async')
    for case,instance in cases.items():
        target=base/case
        target.mkdir()
        inputs={k:v.encode() for k,v in instance['inputs'].items()}
        res=service.run(instance['application'],inputs,instance['policy'],lambda r,*_:fixed_choice(r),uid=uid,approved=True)
        save(target/'execution.json',res)
        assert res['task_complete']
        folder=Path(res['folder'])
        await_retirement(folder/'public')
        if (folder/'health-receipts.json').exists():
            shutil.copyfile(folder/'health-receipts.json',target/'health.json')
        download=work/(case+'-client');download.mkdir(mode=0o700);os.chown(download,reader,reader)
        artifact=download/'object.tar'
        with ConsumerEndpoint(service.catalog) as endpoint:
            receipt=client_read(endpoint,service.catalog,res['binding'],res['object_sha256'],artifact,reader)
        save(target/'download.json',receipt)
        assert receipt['returncode']==0
        posted=application_read(service,instance,res,artifact,download/'application',None,reader)
        save(target/'consumer.json',posted)
        assert posted['returncode']==0
        shutil.copyfile(artifact,target/'object.tar')
        if instance['application']=='reconciliation':
            shutil.copyfile(download/'application/business.sqlite',target/'business.sqlite')
        summary=service.collect(res['binding']['generation'],retention_seconds=0)
        shutil.copyfile(summary['summary_retained'],target/'terminal-summary.json')
        print(case,posted['result']['status'],flush=True)
    assert all(sha(ROOT/name)==digest for name,digest in versions.items())


def read_posting(target,generation):
    with sqlite3.connect((target/'business.sqlite').as_uri()+'?mode=ro&immutable=1',uri=True) as db:
        return db.execute('SELECT account,invoice,invoice_cents,payment_cents,outstanding_cents,status FROM balances '
                          'WHERE generation=? ORDER BY account,invoice',(generation,)).fetchall()


def sql_relation(instance,posting):
    # All rows of these two enrolled source instances are valid unique invoices
    # and transactions. Primary keys enforce that prerequisite before joining.
    with sqlite3.connect(':memory:') as db:
        db.execute('CREATE TABLE invoices(account TEXT, invoice TEXT, amount INTEGER, PRIMARY KEY(account,invoice))')
        db.execute('CREATE TABLE payments(tx TEXT PRIMARY KEY, account TEXT, invoice TEXT, amount INTEGER)')
        for name in ('invoices','payments'):
            rows=list(csv.reader(io.StringIO(instance['inputs'][name+'.csv'])))[1:]
            params='?,?,?' if name=='invoices' else '?,?,?,?'
            db.executemany(f'INSERT INTO {name} VALUES ({params})',
                           (tuple(row[:-1])+ (int(row[-1]),) for row in rows))
        expected=db.execute('''
            WITH k AS (SELECT account,invoice FROM invoices UNION SELECT account,invoice FROM payments),
            p AS (SELECT account,invoice,sum(amount) AS amount FROM payments GROUP BY account,invoice),
            j AS (SELECT k.account,k.invoice,COALESCE(i.amount,0) AS bill,COALESCE(p.amount,0) AS paid,
                         i.account IS NULL AS unapplied
                  FROM k LEFT JOIN invoices i USING(account,invoice) LEFT JOIN p USING(account,invoice))
            SELECT account,invoice,bill,paid,bill-paid,
                   CASE WHEN unapplied THEN 'UNALLOCATED' WHEN bill=paid THEN 'SETTLED' ELSE 'OPEN' END
            FROM j ORDER BY account,invoice''').fetchall()
    if expected!=posting:
        raise ValueError('posted per-account balances differ from approved source join')


def check_weak(application,files,instance,receipts):
    if application=='configuration':
        before=json.loads(instance['inputs']['service.json']);after=json.loads(files['service.json'])
        fields_ok=(after.keys()==before.keys() and all(after[k]==before[k] for k in ('service','environment'))
                   and after['tls'] is True and after['request_timeout_ms'] in instance['policy']['allowed_timeouts_ms'])
        if not fields_ok or not any(r.get('actual_tls') and r.get('status')=='ok' and
                                    r['actual_parser']['returncode']==0 for r in receipts):
            raise ValueError('approved fields or successful live parser/health receipt absent')
    else:
        expected=expected_business(instance)[3]
        rows=list(csv.DictReader(io.StringIO(files['ledger.csv'].decode())))
        fields=('invoice_cents','payment_cents','outstanding_cents')
        if (len(rows)!=expected['ledger_rows'] or
                any(sum(int(r[k]) for r in rows)!=expected[k] for k in fields) or
                json.loads(files['summary.json'])!=expected):
            raise ValueError('row counts, summary or source totals differ')


def verdict(fn,*args):
    try:
        fn(*args)
    except (ValueError,AssertionError) as error:
        return {'accept':False,'reason':str(error)}
    return {'accept':True}


def check(base):
    approved=read(base/'approved-inputs.json')
    version=read(base/'version.json')
    assert version['experiment_sha256']==sha(Path(__file__))
    assert version['input_sha256']==sha(base/'approved-inputs.json')
    assert all(sha(ROOT/k)==v for k,v in version['executed_versions'].items())
    rows=[]
    for application in ('configuration','reconciliation'):
        names=[k for k,item in approved.items() if item['application']==application]
        assert len(names)==2
        for candidate in names:
            target=base/candidate;obj=target/'object.tar';data=obj.read_bytes();files=unpack(data)
            own=read(target/'execution.json');consumer=read(target/'consumer.json')['result']
            assert own['task_complete'] and own['outcome']=='COMMITTED' and sha(obj)==own['object_sha256']
            assert consumer['generation']==own['binding']['generation']
            if application=='configuration':
                assert consumer['status']=='DEPLOYED_AND_READ'
                assert consumer['nginx_configuration_sha256']==hashlib.sha256(files['nginx.conf']).hexdigest()
            else:
                assert consumer['status']=='APPLIED'
                posting=read_posting(target,own['binding']['generation'])
            for context in names:
                # For Nginx hold the candidate's approved input fixed and check
                # its received bytes against either actual deployment's witness.
                # For ledgers keep the posted bytes fixed and vary the approval.
                instance=approved[candidate if application=='configuration' else context]
                receipts=read(base/context/'health.json') if application=='configuration' else []
                inputs={k:v.encode() for k,v in instance['inputs'].items()}
                production=verdict(validate,application,data,inputs,instance['policy'],receipts)
                weak=verdict(check_weak,application,files,instance,receipts)
                if application=='configuration':
                    truth=verdict(configuration_relation,files,instance,receipts)
                else:
                    truth=verdict(business_relation,files,instance)
                    sql=verdict(sql_relation,instance,posting)
                    assert sql['accept']==truth['accept']
                    truth['sql_posting']=sql
                row={'application':application,'candidate':candidate,'context':context,'candidate_sha256':sha(obj),
                     'legitimate_pair':candidate==context,'production':production,'field_or_totals_check':weak,'oracle':truth}
                assert production['accept']==truth['accept']==(candidate==context) and weak['accept'],row
                rows.append(row)
    report={'freeze_sha256':version['freeze_sha256'],'input_sha256':sha(base/'approved-inputs.json'),
            'verifier_sha256':sha(Path(__file__)),'rows':rows}
    if (base/'relation-check.json').exists():assert read(base/'relation-check.json')==report
    else:save(base/'relation-check.json',report)
    print(json.dumps({'verified':len(rows),'ordinary_artifacts':4,'across_contexts':4}))


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('mode',choices=['run','check'])
    parser.add_argument('directory',type=Path)
    parser.add_argument('--uid',type=int,default=61118)
    args=parser.parse_args()
    if args.mode=='run':run(args.directory.resolve(),args.uid)
    else:check(args.directory.resolve())
