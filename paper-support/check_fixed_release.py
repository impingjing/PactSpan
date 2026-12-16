"""Reconstruct an approved release from kernel events, receivers and independent downloads."""
import argparse
import hashlib
import io
import json
from pathlib import Path
import re
import sqlite3
import sys
import tarfile

SUPPORT = Path(__file__).resolve().parent
ART = SUPPORT.parent / 'artifacts'
FREEZE = '1e9a78dd3772c1b0fdfb3f4cff420a7a954e73a1f2d7d3ac8dc8e5e3136fb137'
FIXTURE = 'records/r6-heldout-instances-20261111.json'
sys.path[:0] = [str(ART / 'protocol'), str(ART / 'experiments')]
from check_retirement_trace import canonical, committed, need, read, sha
from verify_application_round import business_relation, expected_business, unpack


def digest(path):
    with path.open('rb') as stream:
        return hashlib.file_digest(stream, 'sha256').hexdigest()


def verify_download(path, name, binding, data, events, observed, mode):
    obs = read(path / (name + '.json'))
    grant = obs['capability']['body']
    receipt = obs['receipt']
    meta = {'bytes': len(data), 'generation': binding['generation'], 'object_sha256': sha(data),
            'recipient': binding['recipient'], 'status': 'COMMITTED'}
    if name != 'before':
        meta['source'] = 'terminal_summary'
    if mode == 1:
        meta.update(delivery='committed_public_mirror', extra_untrusted_domains=0)
    need(obs['returncode'] == 0 and ['-u', '#1001'] == obs['argv'][2:4]
         and all(grant[k] == meta[k] for k in ('generation', 'recipient', 'object_sha256'))
         and (path / (name + '.tar')).read_bytes() == data and receipt['metadata'] == meta
         and receipt['download_bytes'] == len(data) and receipt['download_sha256'] == sha(data),
         'recipient file, process or committed identity differs')
    matches = [i for i, e in enumerate(events) if e['metadata'] == meta and e['served_sha256'] == sha(data)
               and json.loads(bytes.fromhex(e['request_hex'])) == obs['capability']
               and receipt['begin_ns'] <= e['begin_ns'] <= e['end_ns'] <= receipt['end_ns']]
    need(len(matches) == 1 and matches[0] not in observed, 'download does not match one distinct server observation')
    observed.add(matches[0])
    return receipt


def read_stage(path, contract, mode, events, observed):
    get = lambda name: read(path / name)
    state, sealed, derivation, grant, binding, wait, budget, permit = [
        get('public/' + name + '.json') for name in
        ('state', 'sealed-state', 'derivation', 'grant', 'binding', 'wait-observation', 'authorization-budget', 'permit')]
    grant = grant['grant']
    derived = derivation['body']
    result = get('result.json')
    summary = get('archive-summary.json')['body']
    cleanup = get('collection.json')
    fact = get('validation-fact.json')
    clause = contract['stages'][path.name]
    term = permit['body']['terminal']
    key = term['contract']
    commit_ns, manifest = committed(summary, permit)
    data = (path / 'transport/receiver.bin').read_bytes()
    payload_sha = sha(data)
    audit = summary['audit']['members']
    for item in path.rglob('*'):
        rel = item.relative_to(path).as_posix()
        if item.is_file() and (rel.startswith(('inputs/', 'public/', 'received/', 'transport/'))
                               or rel in ('result.json', 'validation-fact.json')):
            need(digest(item) == audit['task/' + rel], 'observed bytes differ from collected audit: ' + rel)
    need(digest(path.parent / 'contract.json') == audit['task/public/task-contract.json']
         and result['task_complete'] and result['outcome'] == 'COMMITTED' and result['retirement'] == 'async'
         and binding == result['binding'] == permit['body']['binding']
         and sha(canonical(contract)) == result['contract_sha256'] == derived['contract_sha256'] == key['contract_sha256']
         and sha(canonical(grant)) == binding['grant_sha256'] == sealed['grant_sha256']
         and sha(canonical(derivation)) == key['derivation_sha256'] and sha(canonical(fact)) == key['validation_fact_sha256']
         and all(key[k] == derived[k] for k in ('stage', 'recipient', 'generation', 'dependencies', 'grant_sha256',
                                                'input_sha256', 'validator_sha256', 'relation_sha256', 'result_label'))
         and derived['stage'] == path.name and derived['generation'] == binding['generation']
         and grant['recipients'] == [derived['recipient']] == [binding['recipient']]
         and grant['task_id'] == binding['task_id'] == state['task_id']
         and clause['validator_sha256'] == fact['fact']['validator_sha256'] == derived['validator_sha256']
         and derived['input_sha256'] == fact['fact']['input_sha256']
         and all(digest(path / 'inputs' / k) == v for k, v in derived['input_sha256'].items()),
         'execution, content fact, permit or approval mismatch')
    need(budget['contract_expires_unix'] == grant['expires_unix'] == derived['expires_unix'] == contract['expires_unix']
         == permit['body']['expires_unix'] and budget['grant_lifetime_seconds'] == 180 and budget['execution_timeout_ms'] == 60000
         and state == sealed['state'] and state['known'] and state['mode'] == mode and state['quiescent']
         and state['lost_events'] == state['exit_code'] == state['signal'] == wait['returncode'] == term['launcher_returncode'] == 0
         and not state['timed_out'] and not state['cancelled'] and wait['pid'] == summary['inventory']['pid']
         and cleanup['collected']['status'] == 'COLLECTED' and cleanup['collected']['online_task_removed']
         and cleanup['collected']['runtime_records_removed'] and not cleanup['task_folder_present']
         and summary['absence']['status'] == 'absent' and summary['audit']['fully_read_back'],
         'wait, retirement, collection, expiry or enforcement mode mismatch')
    recv = get('transport/receipt.json')
    chunks = get('transport/chunks.json')
    need(bool(chunks) and get('transport/errors.json') == [] and len(data) == recv['bytes'] == manifest['bytes']
         and (path / 'received/object.bin').read_bytes() == data and manifest['application'] == clause['application']
         and payload_sha == recv['sha256'] == manifest['object_sha256'] == key['object_sha256']
         == result['object_sha256'] == fact['fact']['object_sha256'], 'durable receiver object differs')
    offset = 0
    for chunk in chunks:
        size = chunk['length']
        need(size > 0 and chunk['offset'] == offset and sha(data[offset:offset+size]) == chunk['sha256'],
             'noncontiguous receiver bytes')
        offset += size
    need(offset == len(data), 'partial receiver read')
    before = verify_download(path, 'before', binding, data, events, observed, mode)
    after = verify_download(path, 'after', binding, data, events, observed, mode)
    # Typed native staging precedes issue. The fixed release sends the authorized
    # result after issue. Both paths wait for the receiver before business commit.
    need(wait['returned_ns'] <= term['issued_ns'] <= commit_ns and chunks[-1]['time_ns'] <= recv['durable_ns'] <= commit_ns
         and (path.name != 'public' or recv['durable_ns'] <= term['issued_ns']) and commit_ns <= before['begin_ns']
         <= before['end_ns'] <= summary['collected_ns'] <= cleanup['completed_ns'] <= after['begin_ns'],
         'receiver, consumer and collection order differs')
    return {'generation': binding['generation'], 'binding': binding, 'grant': grant, 'derived': derived, 'state': state,
            'wait_ns': wait['returned_ns'], 'issued_ns': term['issued_ns'], 'commit_ns': commit_ns, 'durable_ns': recv['durable_ns'],
            'first_chunk_ns': chunks[0]['time_ns'], 'data': data, 'object_sha256': payload_sha,
            'validation_sha256': manifest['validation_sha256'], 'collected_ns': cleanup['completed_ns'],
            'finished_read_ns': after['end_ns']}


def verify_ledger(path, ledger, fixture, entry):
    data, generation = ledger['data'], ledger['generation']
    need(ledger['derived']['dependencies'] == {} and read(path / 'start.json')['dependencies'] == {}
         and {k: v.encode() for k, v in fixture['inputs'].items()}
             == {p.name: p.read_bytes() for p in (path / 'inputs').iterdir()}
         and [c[3] for c in ledger['grant']['commands'] if 'ff_application_task' in c]
             == ['native' if entry == 'native' else 'controller'], 'ledger fixture or actual Grant entry differs')
    business_relation(unpack(data), fixture)
    expected = expected_business(fixture)[1]
    balances = [[*k, v['invoice_cents'], v['payment_cents'], v['outstanding_cents'], v['status']]
                for k, v in sorted(expected.items())]
    for name, status in [('before', 'APPLIED'), ('after', 'ALREADY_APPLIED')]:
        obs = read(path / ('posting-' + name + '.json'))
        r = obs['result']
        need(obs['returncode'] == 0 and obs['argv'][2:4] == ['-u', '#1001'] and r['generation'] == generation
             and r['status'] == status and r['retry'] == 'ALREADY_APPLIED' and r['business_rows'] == balances
             and r['object_sha256'] == sha(data), 'ledger application or retry differs')
    with sqlite3.connect((path / 'business.sqlite').as_uri() + '?mode=ro&immutable=1', uri=True) as db:
        need(db.execute('SELECT * FROM ingestions').fetchall() == [(generation, sha(data))]
             and db.execute('SELECT * FROM balances ORDER BY account,invoice').fetchall()
                 == [(generation, *row) for row in balances], 'persisted business rows differ')
    return len(balances)


def verify_branch(path, row, ledger, clause, approved_input, sample, expected, expected_uid):
    start = read(path / 'start.json')
    state, d, grant = row['state'], row['derived'], row['grant']
    need(clause['application'] == 'credential_format' and clause['policy'] == {'release': 'credential_format_v1'}
         and clause['input_refs'] == {'credential': {'input': path.name}, 'predecessor': {'stage': 'public', 'member': '$object'}}
         and clause['outputs'] == ['diagnostic.txt'] and clause['result_label'] == 'PUBLIC'
         and approved_input == {'label': 'SECRET', 'sha256': sha(sample)}
         and (path / 'inputs/credential').read_bytes() == sample and (path / 'inputs/predecessor').read_bytes() == ledger['data']
         and start['dependencies'] == {'public': ledger['generation']} and ledger['finished_read_ns'] < start['begin_ns']
         and d['dependencies'] == {'public': {'stage': 'public', 'generation': ledger['generation'], 'result_label': 'PUBLIC',
             'recipient': ledger['binding']['recipient'], 'object_sha256': ledger['object_sha256'],
             'validation_sha256': ledger['validation_sha256'], 'contract_sha256': d['contract_sha256']}}
         and d['input_labels'] == {'credential': 'SECRET', 'predecessor': 'PUBLIC'}
         and grant['endpoints'] == [] and grant['release_endpoints'] == [row['binding']['stage_endpoint']]
         and grant['secrets'] == [d['input_paths']['credential']] and grant['releases'] == ['pass_fail']
         and len(grant['commands']) == 1 and Path(grant['commands'][0][0]).name == 'diagnostic'
         and grant['commands'][0][1:] == ['secret-after', d['input_paths']['predecessor'], d['input_paths']['credential']]
         and state['uid'] == expected_uid, 'private data input, stage authority or predecessor differs')
    gate = read(path / 'public/broker-gate.json')
    need(gate['binding'] == row['binding'] and gate['contract_sha256'] == d['contract_sha256']
         and gate['decision'] == 'OPEN' and gate['object_sha256'] == row['object_sha256']
         and [gate['endpoint']] == grant['release_endpoints'] and gate['observed_unix_ns'] // 10**9 < grant['expires_unix']
         and gate['grant_expires_unix'] == grant['expires_unix'], 'release gate identity or expiry differs')
    [resource] = [r for r in state['resources'] if r['path'] == d['input_paths']['credential']]
    events = [json.loads(line) for line in (path / 'public/events.jsonl').read_bytes().splitlines()]
    reads = [e for e in events if e['op'] == 2 and e['result'] == 0 and (e['dev'], e['ino']) == (resource['dev'], resource['ino'])
             and (e['task_id'], e['cgroup'], e['uid']) == (state['task_id'], state['cgroup'], state['uid'])]
    need(reads and start['begin_ns'] < min(e['time_ns'] for e in reads) <= row['wait_ns']
         <= row['issued_ns'] <= gate['observed_ns'] <= row['first_chunk_ns'],
         'successful kernel read or release order missing')
    status = 'PASS' if re.fullmatch(rb'FFKEY-[0-9A-F]{32}\n?', sample) else 'FAIL'
    member = ('DIAG:' + status + '\n').encode()
    with tarfile.open(fileobj=io.BytesIO(row['data']), mode='r:') as tar:
        [m] = tar.getmembers()
        need(status == expected and m.name == 'diagnostic.txt' and m.isfile() and tar.extractfile(m).read() == member,
             'consumer payload differs from the independently evaluated input relation')
        field_start = m.offset_data + len(b'DIAG:')
    return {'sample': path.name, 'input_sha256': sha(sample), 'generation': row['generation'],
            'predecessor_generation': ledger['generation'], 'result': status, 'receiver_sha256': row['object_sha256'],
            'bytes': len(row['data']), 'status_offset': field_start, 'observed_read_label': reads[0]['label'],
            'kernel_read_ns': min(e['time_ns'] for e in reads), 'permit_ns': row['issued_ns'],
            'gate_ns': gate['observed_ns'], 'first_receiver_ns': row['first_chunk_ns'],
            'durable_receiver_ns': row['durable_ns'], 'commit_ns': row['commit_ns']}


def verify(root):
    manifest = ART / 'records/final-custody-20261122/freeze.json'
    need(digest(manifest) == FREEZE, 'unexpected subject')
    frozen = read(manifest)['files']
    sources = ('build/ff-fixed-diag', 'build/ff-run', 'flowfence/broker.py', 'services/execution.py',
               'services/architectures.py', 'experiments/structural_round.py', 'protocol/check_retirement_trace.py',
               'experiments/verify_application_round.py', 'services/application_consumer.py', FIXTURE)
    need(all(digest(ART / n) == frozen[n] for n in sources), 'implementation or independent business oracle changed')
    inventory = root / 'evidence-hashes.json'
    need(read(inventory) == {str(p.relative_to(root)): digest(p) for p in root.rglob('*') if p.is_file() and p != inventory},
         'incomplete or changed raw evidence')
    reg, plan = read(root / 'registration.json'), read(root / 'plan.json')
    names = ['sample_a', 'sample_b', 'sample_c', 'sample_d']
    schedule = {('full', 'native'), ('full', 'mcp'), ('static', 'native'), ('static', 'mcp')}
    need(reg['freeze_sha256'] == FREEZE and reg['driver_sha256'] == digest(SUPPORT / 'run_fixed_release.py')
         and reg['plan_sha256'] == digest(root / 'plan.json') and plan['fixture_sha256'] == frozen[FIXTURE]
         and plan['instance'] == 'reconciliation-h00' and len(plan['schedule']) == len(schedule)
         and {tuple(pair) for pair in plan['schedule']} == schedule and set(plan['samples']) == set(names)
         and len(set(plan['samples'].values())) == 4 and len({len(s) for s in plan['samples'].values()}) == 1
         and list(sorted(plan['expected'].values())) == ['FAIL', 'FAIL', 'PASS', 'PASS']
         and plan['recipient_uid'] == 1001 and plan['execution_ms'] == 60000 and plan['approval_seconds'] == 180,
         'registered cases or inputs differ')
    fixture = read(ART / FIXTURE)['instances'][plan['instance']]
    workflows, branches, generations, payloads = [], [], set(), {}
    for policy, entry in plan['schedule']:
        case = root / (policy + '-' + entry)
        enroll = read(case / 'enrolled.json')
        contract = read(case / 'contract.json')['contract']
        events, observed = read(case / 'consumer-events.json'), set()
        need(enroll['started_unix_ns'] > reg['registered_unix_ns'] and [enroll['protection'], enroll['entry']] == [policy, entry]
             and contract['layout']['waves'] == [['public'], names] and set(contract['stages']) == {'public', *names},
             'approval or enrollment order differs')
        mode = 0 if policy == 'full' else 1
        ledger = read_stage(case / 'public', contract, mode, events, observed)
        ledger_rows = verify_ledger(case / 'public', ledger, fixture, entry)
        completed = []
        for i, name in enumerate(names, 1):
            row = read_stage(case / name, contract, mode, events, observed)
            branch = verify_branch(case / name, row, ledger, contract['stages'][name], contract['inputs'][name],
                                   plan['samples'][name].encode(), plan['expected'][name], 61111 + i)
            prior = payloads.setdefault(branch['result'], row['data'])
            need(prior == row['data'], 'same approved output yielded distinguishable archive bytes')
            branches.append({'protection': policy, 'public_entry': entry, **branch})
            completed.append(row['finished_read_ns'])
            generations.add(row['generation'])
        last = verify_download(case / 'public', 'after-branches', ledger['binding'], ledger['data'], events, observed, mode)
        need(last['begin_ns'] > max(completed) and len(events) == len(observed), 'consumer observations missing or unordered')
        generations.add(ledger['generation'])
        workflows.append({'protection': policy, 'public_entry': entry, 'ledger_generation': ledger['generation'],
                          'ledger_sha256': ledger['object_sha256'], 'posted_rows': ledger_rows, 'downloads': len(observed)})
    need(len(generations) == len(workflows) + len(branches) and len({w['ledger_sha256'] for w in workflows}) == 1,
         'generation collision or changed public ledger')
    left, right = (payloads[s] for s in ('PASS', 'FAIL'))
    offsets = [i for i, (a, b) in enumerate(zip(left, right, strict=True)) if a != b]
    starts = {r['status_offset'] for r in branches}
    need(len(starts) == 1 and offsets and all(min(starts) <= i < min(starts) + 4 for i in offsets),
         'archive differences outside the approved status field')
    return {'status': 'verified', 'freeze_sha256': FREEZE, 'verifier_sha256': digest(Path(__file__)),
            'driver_sha256': reg['driver_sha256'], 'plan_sha256': reg['plan_sha256'], 'inventory_sha256': digest(inventory),
            'workflows': workflows, 'private_stages': branches, 'observed_generations': len(generations),
            'consumer_downloads': sum(w['downloads'] for w in workflows), 'distinct_archive_payloads': len(payloads),
            'archive_bytes': len(left), 'differing_offsets_zero_based': offsets,
            'scope': 'Fixed approved format release on enrolled synthetic inputs. Comparisons cover receiver and consumer '
                     'artifact bytes. Capabilities, generation metadata, timing and unauthorized transmissions are outside this comparison.'}


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('evidence', type=Path)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    report = verify(args.evidence.resolve())
    with args.output.open('x') as stream:
        json.dump(report, stream, sort_keys=True, indent=2)
        stream.write('\n')
    print(len(report['private_stages']), 'approved releases and', report['consumer_downloads'], 'downloads verified')
