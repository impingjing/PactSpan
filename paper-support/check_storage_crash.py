"""Reconcile both sides of a process loss against the frozen workload and two SQLite databases."""
import argparse
from contextlib import closing
import hashlib
import itertools
import json
from pathlib import Path
import re
import sqlite3
import sys
import uuid

SUPPORT = Path(__file__).resolve().parent
ART = SUPPORT.parent/'artifacts'
FREEZE = '1e9a78dd3772c1b0fdfb3f4cff420a7a954e73a1f2d7d3ac8dc8e5e3136fb137'
FIXTURE = 'records/r6-heldout-instances-20261111.json'


def need(condition, message):
    if not condition:
        raise ValueError(message)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def digest(path):
    return sha(path.read_bytes())


def load(path):
    return json.loads(path.read_bytes())


def lines(path):
    return [json.loads(line) for line in path.read_bytes().splitlines()]


def body_digest(value):
    return sha(json.dumps(value, sort_keys=True, separators=(',', ':')).encode())


def database(path):
    db = sqlite3.connect(path.resolve().as_uri()+'?mode=ro&immutable=1', uri=True)
    need(db.execute('PRAGMA integrity_check').fetchall() == [('ok',)], 'invalid SQLite database')
    return closing(db)


def case_result(folder, plan, ready, fixture):
    from verify_application_round import business_relation, expected_business, unpack
    case = folder.name
    policy, entry, boundary = case.split('-')
    committed = boundary == 'after'
    peer = folder/'peer'
    snapshot = load(folder/'peer-snapshot.json')
    observed = {p.name:digest(p) for p in peer.iterdir()}
    need(snapshot['case'] == case and snapshot['event'] == 'finished' and snapshot['files'] == observed and
         set(observed) == {'transaction.json','processes.json','requests.jsonl','reply.json','store.sqlite'},
         'retrieved files differ from the stopped remote store')
    task = load(folder/'task.json')
    binding = load(folder/'binding.json')
    generation = binding['generation']
    approval = load(folder/'approval.json')
    budget = load(folder/'authorization-budget.json')
    grant = load(folder/'grant.json')['grant']
    contract = load(folder/'task-contract.json')['contract']
    execution = load(folder/'execution.json')
    state = load(folder/'state.json')
    need(task['binding'] == execution['binding'] == binding and
         re.fullmatch('[a-f0-9]{64}', generation) and
         approval['contract_sha256'] == body_digest(contract) and
         binding['grant_sha256'] == body_digest(grant) and execution['grant'] == grant, 'execution binding differs')
    need(approval['application'] == 'reconciliation' and approval['policy'] == fixture['policy'] and
         approval['input_sha256'] == {k:sha(v.encode()) for k,v in fixture['inputs'].items()} and
         approval['recipient'] == binding['recipient'] and approval['engine'] == entry and
         approval['uid'] == execution['uid'] == state['uid'] and state['mode'] == execution['mode'] ==
         {'full':0,'compact':1}[policy], 'approved workload or real entry/protection differs')
    need(grant['expires_unix'] == budget['expires_unix'] == budget['contract_expires_unix'] == contract['expires_unix']
         and grant['expires_unix'] - budget['issued_unix_ns']//10**9 == 180
         and (approval['execution_timeout_ms'], approval['grant_lifetime_seconds']) ==
         (budget['execution_timeout_ms'], budget['grant_lifetime_seconds']) == (60000, 180),
         'execution or signed authorization budget differs')
    accepted_file, = folder.glob('*.accepted.json')
    done_file, = folder.glob('*.done.json')
    gate, done = load(accepted_file), load(done_file)
    admission = load(folder/'storage-admission.json')
    key = admission['operation_id']
    staged = (folder/'object.bin').read_bytes()
    object_sha = sha(staged)
    need(done_file.name == accepted_file.name.replace('.accepted.', '.done.') and
         gate['binding'] == done['binding'] == binding and gate['contract_sha256'] == approval['contract_sha256'] and
         gate['operation']['kind'] == 'artifact.stage' and gate['accepted_ns'] < done['finished_ns'] and
         admission == load(folder/'storage-submission.json') and admission['generation'] == generation and
         re.fullmatch('[a-f0-9]{32}', key) and admission['account'] == 'ledger-stage' and
         gate['request_sha256'] == done['request_sha256'] == admission['sha256'] == object_sha and
         admission['bytes'] == len(staged) > 0, 'original operation, object and keyed admission differ')
    business_relation(unpack(staged), fixture)
    requests = lines(peer/'requests.jsonl')
    need([(q['method'],q['key']) for q in requests] == [('POST',key),('GET',key)], 'unexpected wire operations')
    post, query = requests
    tx, reply, switch = (load(peer/file) for file in ('transaction.json','reply.json','processes.json'))
    need(tx['record'] == admission and tx['object_sha256'] == object_sha and tx['object_bytes'] == len(staged) and
         tx['synchronous'] >= 2 and tx['journal_mode'] == 'delete' and tx['in_transaction'] is (not committed),
         'store did not observe this object on the registered side of SQLite commit')
    need(switch['case'] == case and post['pid'] == tx['pid'] == switch['writer'] != switch['reader'] ==
         query['pid'] == reply['pid'] and switch['writer_exit'] == (82 if committed else 81) and
         switch['reader_exit'] == 0 and post['ns'] < tx['ns'] < switch['reaped_ns'] < query['ns'] <
         reply['ns'] < switch['end_ns'], 'GET was not served by a fresh process after the writer exited')
    for field in ('db_dev','db_inode','uid','listener_inode'):
        need(len({record[field] for record in (post,tx,query,reply)}) == 1, 'different store object: '+field)
    need(reply['uid'] == ready['uid'] > 0 and reply['listener_inode'] == ready['listener_inode'] and
         reply['method'] == 'GET' and reply['code'] == (200 if committed else 404), 'lookup outcome differs')
    with database(peer/'store.sqlite') as db:
        objects = db.execute('SELECT id,record,object FROM receipts').fetchall()
        events = db.execute('SELECT method,id FROM events ORDER BY rowid').fetchall()
    recorded = [('POST',key),('GET',key)] if committed else [('GET',key)]
    need(events == recorded and len(objects) == int(committed), 'durable transactions differ from actual requests')
    need(load(folder/'storage-submit-exit.json')['returncode'] != 0 and
         (load(folder/'storage-lookup-exit.json')['returncode'] == 0) == committed,
         'local submit or lookup outcome differs')
    consumer = load(folder/'consumer.json')
    receipt = consumer['receipt']
    actual = (folder/'consumer.tar').read_bytes()
    decision = 'COMMITTED' if committed else 'ABORTED'
    need(consumer['returncode'] == 0 and '#'+str(plan['reader_uid']) in consumer['argv'] and
         Path(consumer['argv'][-1]).parts[-2:] == (case,'artifact.tar') and
         task['end_ns'] <= receipt['begin_ns'] <= receipt['end_ns'] and
         task['outcome'] == receipt['metadata']['status'] == decision and task['task_complete'] is committed and
         receipt['download_bytes'] == len(actual) and receipt['download_sha256'] == sha(actual) and
         actual == (staged if committed else b''), 'recipient differs from the business disposition')
    evidence = folder/'storage-confirmed.json'
    business_db, posted = folder/'business.sqlite', folder/'posting.json'
    need(all(p.exists() == committed for p in (evidence,business_db,posted)), 'unexpected receipt or posting evidence')
    balances = []
    if committed:
        (stored_key, fact_json, obj), = objects
        fact, confirmation = json.loads(fact_json), load(evidence)
        need(stored_key == key and obj == actual and fact['record'] == admission and
             confirmation == dict(fact, observed_via='lookup') and done['outcome'] == 'RECEIVED' and
             task['contract_sha256'] == approval['contract_sha256'] and
             receipt['metadata']['generation'] == generation and receipt['metadata']['recipient'] == binding['recipient']
             and receipt['metadata']['object_sha256'] == task['object_sha256'] == object_sha, 'keyed receipt differs')
        with database(business_db) as db:
            need(db.execute('SELECT generation,object_sha256 FROM ingestions').fetchall() == [(generation,object_sha)],
                 'missing or repeated consumption')
            balances = db.execute('SELECT generation,account,invoice,invoice_cents,payment_cents,outstanding_cents,status '
                                  'FROM balances ORDER BY account,invoice').fetchall()
        _, expected, _, _ = expected_business(fixture)
        expected_balances = [(generation, *key, *(fields[f] for f in ('invoice_cents','payment_cents','outstanding_cents','status')))
                             for key,fields in sorted(expected.items())]
        posting = load(posted)
        need(balances == expected_balances and posting['returncode'] == 0 and
             posting['result']['status'] == 'APPLIED' and posting['result']['retry'] == 'ALREADY_APPLIED' and
             posting['result']['business_rows'] == [list(row[1:]) for row in balances], 'posted businesses differ')
    else:
        need(done['outcome'] == 'UNKNOWN_AFTER_TRANSPORT' and task.get('object_sha256') is None and
             task['disposition']['effects']['uncertain'] == task['disposition']['effects']['operations'] == 1,
             'missing keyed receipt acquired a result authorization')
    return dict(policy=policy, entry=entry, exit_boundary=boundary, generation=generation, operation_id=key,
                object_sha256=object_sha, writer_pid=post['pid'], lookup_pid=query['pid'], lookup_http=reply['code'],
                network_posts=1, network_gets=1, durable_posts=sum(m=='POST' for m,_ in events),
                staged_bytes=len(staged), backend_bytes=sum(len(obj) for _,_,obj in objects),
                disposition=done['outcome'], decision=decision, consumer_bytes=len(actual), business_rows=len(balances))


def verify(root):
    manifest = ART/'records/final-custody-20261122/freeze.json'
    need(__debug__ and digest(manifest) == FREEZE, 'expected the original frozen inputs')
    frozen = load(manifest)['files']
    for name in (FIXTURE, 'experiments/verify_application_round.py','services/idempotent_storage.py',
                 'experiments/idempotent_store_round.py','services/application_consumer.py','services/consumer.py',
                 'services/architectures.py', 'services/execution.py', 'flowfence/policy.py'):
        need(digest(ART/name) == frozen[name], 'frozen implementation differs: '+name)
    sys.path.insert(0, str(ART/'experiments'))
    inventory = load(root/'inventory.json')
    paths = {str(p.relative_to(root)):digest(p) for p in root.rglob('*') if p.is_file() and p != root/'inventory.json'}
    need(paths == inventory, 'archived raw files differ')
    plan, local, peer, ssh = (load(root/n) for n in ('plan.json','local.json','peer.json','ssh.json'))
    schedule = ['-'.join(t) for t in itertools.product(('full','compact'),('native','mcp'),('before','after'))]
    need(plan['freeze'] == FREEZE and plan['schedule'] == schedule and plan['fixture'] == FIXTURE and
         plan['instance'] == 'reconciliation-h00' and plan['reader_uid'] > 0 and
         (plan['execution_ms'],plan['authorization_s']) == (60000,180) and local['plan_sha256'] == digest(root/'plan.json')
         and local['start_unix_ns'] >= plan['registered_unix_ns'], 'study registration differs')
    files = ('storage_crash_peer.py','run_storage_crash.py','remote_storage_peer.py','run_remote_store.py')
    need(plan['source_sha256'] == {name:digest(SUPPORT/name) for name in files} and
         plan['source_sha256']['storage_crash_peer.py'] == peer['supervisor_sha256'] and
         plan['source_sha256']['remote_storage_peer.py'] == peer['helper_sha256'] and
         peer['sources'] == {name:frozen[name] for name in ('flowfence/policy.py','services/idempotent_storage.py',
                                                           'experiments/idempotent_store_round.py')}, 'driver or HTTP code differs')
    prior = ART/'results/final-two-vm-store-20261122-oracle.json'
    need(digest(prior) == '2de56f5fc5b3f19d49fcbc36dd97b0577f912c76b9593256c15f74062cabf969' and
         ssh['host_key'].split()[-1] == load(prior)['peer']['host_key_fingerprint'] and
         uuid.UUID(local['boot']) != uuid.UUID(peer['boot']) and ssh['boot'] == peer['boot'] and
         ssh['kernel'] == peer['kernel'] and peer['event'] == 'ready', 'authenticated VM placement differs')
    fixture = load(ART/FIXTURE)['instances'][plan['instance']]
    results = [case_result(root/name, plan, peer, fixture) for name in schedule]
    need(all(len({r[field] for r in results}) == len(schedule) for field in ('generation','operation_id')),
         'reused task or store operation')
    return dict(status='verified', freeze_sha256=FREEZE, verifier_sha256=digest(Path(__file__)),
                inventory_sha256=digest(root/'inventory.json'), plan_sha256=digest(root/'plan.json'),
                local_kernel=local['kernel'], peer_kernel=peer['kernel'], cases=results,
                scope='Two VM boots on one physical host. The remote request process exited at SQLite commit; the local staging endpoint, listener supervisor and guest kernels survived.')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('run', type=Path)
    parser.add_argument('--output', required=True, type=Path)
    args = parser.parse_args()
    need(not args.output.resolve().is_relative_to(args.run.resolve()), 'keep the oracle outside the raw archive')
    summary = verify(args.run)
    with args.output.open('x') as stream:
        json.dump(summary, stream, indent=2, sort_keys=True)
        stream.write('\n')
    print('Verified the two SQLite commit boundaries across all eight independent consumers.')
