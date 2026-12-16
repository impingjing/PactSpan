"""Compare the frozen reconciliation relation with the complete balances posted by the consumer."""
import argparse
from collections import defaultdict
from contextlib import closing
import csv
import io
import json
from pathlib import Path
import sqlite3
import sys
import tarfile

from paper_evidence import ART, FREEZE, MANIFEST, checked_json

sys.path[:0] = [str(ART), str(ART/'experiments')]
from flowfence.policy import canonical, PolicyDenied
from services.contracts import validate
from verify_application_round import business_relation, expected_business, sha, unpack
from verify_final_service_cost import digest, inspect, need, read

COLUMNS = ('account','invoice','invoice_cents','payment_cents','outstanding_cents','status')


def records(data):
    return list(csv.DictReader(io.StringIO(data.decode('ascii'))))


def negative(check, exception, reason):
    try:
        check()
    except exception as exc:
        need(str(exc) == reason, 'offline comparison failed on a different condition: ' + str(exc))
        return str(exc)
    raise ValueError('checker accepted a ledger under the other approved source')


def check_inputs(books, original):
    need(set(books) == {'book-a','book-b'}, 'unexpected registered batches')
    a, b = books['book-a'], books['book-b']
    need(a == original and a['application'] == b['application'] == 'reconciliation' and a['policy'] == b['policy']
         and set(a['inputs']) == set(b['inputs']) == {'invoices.csv','payments.csv'}
         and a['inputs']['invoices.csv'] == b['inputs']['invoices.csv'], 'registered applications or invoices differ')
    left, right = (list(csv.reader(io.StringIO(book['inputs']['payments.csv']))) for book in (a,b))
    need(left[0] == right[0] == ['transaction','account','invoice','amount_cents'] and left[3:] == right[3:]
         and left[1][1:] == right[1][1:] and left[2][1:] == right[2][1:]
         and [left[1][0],left[2][0]] == [right[2][0],right[1][0]]
         and left[1][0] != left[2][0] and left[1][-1] == left[2][-1]
         and left[1][1:3] != left[2][1:3], 'the source records differ outside the two remittance references')


def observe(folder, item, books, generations):
    book = item['instance']
    other = 'book-b' if book == 'book-a' else 'book-a'
    instance = books[book]
    need(inspect(folder, item, instance, generations, FREEZE)[0] == 'completed', 'enrolled job did not complete')
    outcome = read(folder/'outcome.json')
    generation = outcome['generation']
    data = (folder/'consumer.tar').read_bytes()
    files = unpack(data)
    digest_obj = sha(data)
    posted = outcome['business']['result']
    need(posted['status'] == 'APPLIED' and posted['retry'] == 'ALREADY_APPLIED' and posted['object_sha256'] ==
         digest_obj and posted['generation'] == generation, 'consumer outcome differs')
    with closing(sqlite3.connect((folder/'business.sqlite').resolve().as_uri() + '?immutable=1&mode=ro', uri=True)) as db:
        need(db.execute('PRAGMA integrity_check').fetchall() == [('ok',)]
             and db.execute('SELECT generation,object_sha256 FROM ingestions').fetchall() == [(generation, digest_obj)]
             and db.execute('SELECT DISTINCT generation FROM balances').fetchall() == [(generation,)], 'ingestion differs')
        balances = db.execute('SELECT account,invoice,invoice_cents,payment_cents,outstanding_cents,status '
                              'FROM balances ORDER BY account,invoice').fetchall()
    def expected(source):
        ledger = expected_business(source)[1]
        return [(*key, *(ledger[key][k] for k in COLUMNS[2:])) for key in sorted(ledger)]
    need(balances == [tuple(row) for row in posted['business_rows']] == expected(instance) == expected(books[other]),
         'approved batches differ in a customer balance, or the database differs from its source')
    def production(source):
        return validate('reconciliation', data, {n:v.encode() for n,v in source['inputs'].items()}, source['policy'])
    valid = production(instance)
    business_relation(files, instance)
    production_error = negative(lambda:production(books[other]), PolicyDenied, 'transaction witness set differs')
    oracle_error = negative(lambda:business_relation(files, books[other]), ValueError,
                            'independent recomputed account/transaction relation differs')
    fact_sha = None
    if (folder/'api.json').is_file():
        with tarfile.open(folder/'audit.tar.gz') as archive:
            def get(name):
                return json.load(archive.extractfile('task/'+name))
            approval, fact, permit = get('approval.json'), get('validation-fact.json'), get('public/permit.json')['body']
            attested = permit['terminal']['contract']
            fact_sha = sha(canonical(fact))
            need(approval['input_sha256'] == attested['input_sha256'] == fact['fact']['input_sha256'] ==
                 {n:sha(v.encode()) for n,v in instance['inputs'].items()}
                 and approval['execution_timeout_ms'] == 60000 and approval['grant_lifetime_seconds'] == 180
                 and get('validation.json') == valid and attested['validation_fact_sha256'] == fact_sha
                 and attested['validation_sha256'] == sha(canonical(valid)) == fact['fact']['validation_sha256']
                 and attested['object_sha256'] == digest_obj == fact['fact']['object_sha256']
                 and permit['binding']['generation'] == attested['generation'] == generation, 'permit or fact differs')
    return dict(instance=book, configuration=item['configuration'], generation=generation, object_sha256=digest_obj,
        payments_sha256=sha(instance['inputs']['payments.csv'].encode()), database_sha256=digest(folder/'business.sqlite'),
        balance_rows=len(balances), balances_sha256=sha(canonical(balances)), validation_fact_sha256=fact_sha,
        production_other_source=production_error, independent_other_source=oracle_error), files


def verify(root):
    frozen = checked_json(MANIFEST, FREEZE)['files']
    for name in ('experiments/final_service_cost.py','experiments/native_cost_subject.py','experiments/verify_final_service_cost.py',
                 'experiments/verify_application_round.py','services/reconciliation_relation.py','services/application_consumer.py',
                 'services/contracts.py','flowfence/policy.py'):
        need(digest(ART/name) == frozen[name], 'implementation changed: '+name)
    inventory = read(root/'evidence-hashes.json')
    need(inventory == {str(p.relative_to(root)):digest(p) for p in root.rglob('*') if p.is_file()
                       and p != root/'evidence-hashes.json'}, 'evidence membership or bytes changed')
    plan, registered = read(root/'plan.json'), read(root/'registration.json')
    need(digest(root/'plan.json') == registered['plan_sha256'] and registered['freeze_sha256'] == FREEZE
         and registered['driver_sha256'] == digest(Path(__file__).with_name('run_payment_references.py'))
         and (plan['execution_ms'], plan['grant_seconds'], plan['renewed']) == (60000,180,False), 'enrollment differs')
    fixture = 'records/r6-heldout-instances-20261111.json'
    original = checked_json(ART/fixture, frozen[fixture])['instances']['reconciliation-h00']
    need(plan['fixture_sha256'] == frozen[fixture], 'wrong base fixture')
    books = plan['instances']
    check_inputs(books, original)
    arms = {'host-native','admission-native','full-native-async','full-mcp-async','compact-native-async','compact-mcp-async'}
    schedule = plan['schedule']
    need(len(schedule) == len(books)*len(arms) and {(i['configuration'],i['instance']) for i in schedule}
         == {(arm,book) for arm in arms for book in books}, 'incomplete cohort')
    comparisons = defaultdict(dict)
    generations, rows = set(), []
    for i,item in enumerate(schedule,1):
        folder = root/f'{i:04}'
        need(read(folder/'outcome.json')['begin_ns'] > registered['monotonic_ns'], 'job preceded registration')
        row, files = observe(folder, item, books, generations)
        comparisons[item['configuration']][item['instance']] = files
        rows.append(row)
    pairs = []
    for arm, pair in sorted(comparisons.items()):
        a, b = pair['book-a'], pair['book-b']
        need(set(a) == set(b) and {n for n in a if a[n] != b[n]} == {'ledger.csv'}, 'different non-ledger content')
        left, right = records(a['ledger.csv']), records(b['ledger.csv'])
        changed = []
        for first, second in zip(left, right, strict=True):
            differing = {k for k in first if first[k] != second[k]}
            if differing:
                need(differing == {'payment_transactions'}, 'a field other than the remittance references differs')
                changed.append([first['account'],first['invoice'],first['payment_transactions'],second['payment_transactions']])
        need(len(changed) == 2 and changed[0][2:] == list(reversed(changed[1][2:])), 'unexpected transaction associations')
        pairs.append(dict(configuration=arm, changed_invoices=changed))
    return dict(status='verified', freeze_sha256=FREEZE, verifier_sha256=digest(Path(__file__)),
        driver_sha256=registered['driver_sha256'], inventory_sha256=digest(root/'evidence-hashes.json'),
        plan_sha256=registered['plan_sha256'], registration_sha256=digest(root/'registration.json'),
        scope='Ordinary, separately authorized books. Both actually posted. The other-source check is offline.',
        cases=rows, pairs=pairs)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('root',type=Path)
    parser.add_argument('--output',type=Path,required=True)
    args = parser.parse_args()
    result = verify(args.root.resolve())
    with args.output.open('x') as stream:
        json.dump(result,stream,indent=2,sort_keys=True)
        stream.write('\n')
    print('Verified',len(result['pairs']),'pairs of independently posted remittance batches')
