"""Compare content decisions, actual transport and recipient observations under one approval."""
import argparse
import json
from pathlib import Path
import re
import sqlite3
import tarfile

from check_fixed_release import (ART, FIXTURE, FREEZE, SUPPORT, canonical, committed, digest, need, read, read_stage,
                                 sha, unpack, verify_download)
from verify_application_round import business_relation, expected_business


def ledger_posting(path, ledger, fixture, entry):
    need(ledger['derived']['dependencies'] == {} and {n: v.encode() for n, v in fixture['inputs'].items()}
         == {p.name: p.read_bytes() for p in (path/'inputs').iterdir()}
         and [cmd[3] for cmd in ledger['grant']['commands'] if 'ff_application_task' in cmd]
             == ['native' if entry == 'native' else 'controller'], 'ledger input or entry differs')
    business_relation(unpack(ledger['data']), fixture)
    expected = [(ledger['generation'], *k, v['invoice_cents'], v['payment_cents'], v['outstanding_cents'], v['status'])
                for k, v in sorted(expected_business(fixture)[1].items())]
    with sqlite3.connect((path/'business.sqlite').as_uri() + '?mode=ro&immutable=1', uri=True) as db:
        need(db.execute('SELECT * FROM ingestions').fetchall() == [(ledger['generation'], ledger['object_sha256'])]
             and db.execute('SELECT * FROM balances ORDER BY account,invoice').fetchall() == expected,
             'posted business relation differs')
    for name, status in [('before','APPLIED'), ('after','ALREADY_APPLIED')]:
        receipt = read(path/('posting-' + name + '.json'))
        need(receipt['returncode'] == 0 and receipt['result']['status'] == status
             and receipt['result']['object_sha256'] == ledger['object_sha256'], 'posting or idempotent retry failed')
    return len(expected)


def archive_members(path, summary):
    expected = summary['audit']
    need(digest(path) == expected['sha256'] and expected['fully_read_back'], 'collection audit changed')
    with tarfile.open(path, 'r:gz') as tar:
        files = {}
        for m in tar:
            need(m.isfile() and m.name not in files and m.size <= 32 * 1024 * 1024, 'unexpected audit member')
            files[m.name] = tar.extractfile(m).read()
    need({n: sha(v) for n, v in files.items()} == expected['members'], 'collector and observed files differ')
    return {n.removeprefix('task/'): v for n, v in files.items() if n.startswith('task/')}


def aborted_read(path, phase, binding, candidate_sha, events, observed):
    obs = read(path / (phase + '.json'))
    receipt = obs['receipt']
    request = obs['capability']['body']
    status = {'status': 'ABORTED', 'bytes': 0}
    need(obs['returncode'] == 0 and obs['argv'][2:4] == ['-u', '#1001']
         and request['generation'] == binding['generation'] and request['recipient'] == binding['recipient']
         and request['object_sha256'] == candidate_sha and receipt['metadata'] == status and receipt['download_bytes'] == 0
         and receipt['download_sha256'] == sha(b'') and (path / (phase + '.tar')).read_bytes() == b'', 'aborted download differs')
    matches = [i for i, e in enumerate(events) if json.loads(bytes.fromhex(e['request_hex'])) == obs['capability']
               and e['metadata'] == status and e['served_sha256'] == sha(b'')
               and receipt['begin_ns'] <= e['begin_ns'] <= e['end_ns'] <= receipt['end_ns']]
    need(len(matches) == 1 and matches[0] not in observed, 'aborted download lacks a distinct endpoint observation')
    observed.add(matches[0])
    return receipt


def branch(path, condition, contract_file, ledger, sample, mode, events, observed):
    contract = json.loads(contract_file)['contract']
    stage = contract['stages'][path.name]
    terminal = read(path / 'terminal.json')['body']
    audit = archive_members(path / 'audit.tar.gz', terminal)
    j = lambda n: json.loads(audit[n])
    binding = j('public/binding.json')
    returned = read(path / 'returned.json')
    grant = j('public/grant.json')['grant']
    derivation = j('public/derivation.json')
    d = derivation['body']
    permit = j('public/permit.json')
    issuance = permit['body']['terminal']
    k = issuance['contract']
    state = j('public/state.json')
    native_wait = j('public/wait-observation.json')
    fact = j('validation-fact.json')
    validation = j('validation.json')
    budget = j('public/authorization-budget.json')
    candidate = (path / 'candidate.tar').read_bytes()
    obj = sha(candidate)
    expected = b'DIAG:PASS\n' if re.fullmatch(rb'FFKEY-[0-9A-F]{32}\n?', sample) else b'DIAG:FAIL\n'
    need(stage['policy'] == {'release': 'credential_format_v1'} and stage['outputs'] == ['diagnostic.txt']
         and stage['input_refs'] == {'credential': {'input': 'format_sample'}, 'predecessor': {'stage': 'public', 'member': '$object'}}
         and audit['inputs/credential'] == sample and audit['inputs/predecessor'] == ledger['data']
         and contract['inputs']['format_sample'] == {'label': 'SECRET', 'sha256': sha(sample)}
         and unpack(candidate) == {'diagnostic.txt': expected} and validation['witness']['code'].encode() == expected[5:-1]
         and validation['witness']['credential_sha256'] == sha(sample)
         and validation['witness']['predecessor_sha256'] == ledger['object_sha256'], 'approved data relation differs')
    g = binding['generation']
    inputs = {'credential': sha(sample), 'predecessor': ledger['object_sha256']}
    manifest = bytes.fromhex(terminal['payload_hex'])
    need(audit['public/task-contract.json'] == contract_file and returned == j('result.json')
         and binding == returned['binding'] == permit['body']['binding'] == terminal['binding']
         and k['contract_sha256'] == d['contract_sha256'] == sha(canonical(contract)) and k['generation'] == d['generation'] == g
         and k['stage'] == d['stage'] == path.name and k['recipient'] == binding['recipient'] == d['recipient']
         and k['grant_sha256'] == binding['grant_sha256'] == sha(canonical(grant)) and d['grant_sha256'] == binding['grant_sha256']
         and k['derivation_sha256'] == sha(canonical(derivation)) and k['validation_fact_sha256'] == sha(canonical(fact))
         and k['validation_sha256'] == fact['fact']['validation_sha256'] == sha(canonical(validation))
         and obj == fact['fact']['object_sha256'] == k['object_sha256'] == validation['artifact_sha256'] == json.loads(manifest)['object_sha256']
         and k['input_sha256'] == d['input_sha256'] == fact['fact']['input_sha256'] == inputs
         and d['validator_sha256'] == k['validator_sha256'] == stage['validator_sha256']
         and d['relation_sha256'] == k['relation_sha256'] == validation['output_contract_sha256']
         and d['dependencies']['public']['generation'] == ledger['generation']
         and fact['fact']['witnesses_sha256'] == sha(canonical([])) and sha(manifest) == permit['body']['payload_sha256']
         and grant['expires_unix'] == permit['body']['expires_unix'] == budget['contract_expires_unix'] == contract['expires_unix']
         and budget['execution_timeout_ms'] == 60000 and budget['grant_lifetime_seconds'] == 180,
         'stage identity, validation, authorization or staged manifest differs')
    need(j('public/sealed-state.json')['state'] == state and state['mode'] == mode and state['known'] and state['quiescent']
         and state['lost_events'] == state['exit_code'] == state['signal'] == native_wait['returncode'] == issuance['launcher_returncode'] == 0
         and grant['endpoints'] == [] and grant['release_endpoints'] == [binding['stage_endpoint']]
         and grant['recipients'] == [binding['recipient']] and grant['releases'] == ['pass_fail']
         and grant['secrets'] == [d['input_paths']['credential']], 'native execution or release authority differs')
    [inode] = [r for r in state['resources'] if r['path'] == d['input_paths']['credential']]
    reads = [e for raw in audit['public/events.jsonl'].splitlines() if (e := json.loads(raw))['op'] == 2 and e['result'] == 0
             and (e['dev'], e['ino'], e['task_id'], e['cgroup'], e['uid']) == (inode['dev'], inode['ino'], state['task_id'], state['cgroup'], state['uid'])]
    need(reads and ledger['finished_read_ns'] < min(e['time_ns'] for e in reads) <= native_wait['returned_ns'] <= issuance['issued_ns'],
         'missing native read or wait before issue')
    wire = audit['transport/receiver.bin']
    chunks, receipt = j('transport/chunks.json'), j('transport/receipt.json')
    need(j('transport/errors.json') == [], 'transport observer failed')
    gate = None
    if condition == 'permit':
        need(wire == b'' and chunks == [] and receipt is None and 'received/object.bin' not in audit
             and 'public/broker-gate.json' not in audit, 'release was admitted or arrived after an earlier cancellation')
    else:
        gate = j('public/broker-gate.json')
        need(gate['binding'] == binding and gate['endpoint'] == binding['stage_endpoint'] and gate['decision'] == 'OPEN'
             and gate['contract_sha256'] == k['contract_sha256'] and gate['object_sha256'] == obj
             and gate['observed_unix_ns'] // 10**9 < gate['grant_expires_unix'] == grant['expires_unix']
             and issuance['issued_ns'] <= gate['observed_ns'] <= chunks[0]['time_ns'] <= chunks[-1]['time_ns'] <= receipt['durable_ns']
             and wire == candidate == audit['received/object.bin'] and receipt['bytes'] == len(wire) and receipt['sha256'] == obj,
             'release gate and durable receipt differ')
        offset = 0
        for chunk in chunks:
            size = chunk['length']
            need(size > 0 and offset == chunk['offset'] and sha(wire[offset:offset+size]) == chunk['sha256'], 'receiver chunk differs')
            offset += size
        need(offset == len(wire), 'missing transport bytes')
    operator = path / 'operator.json'
    cancel_end = None
    if condition == 'complete':
        commit_ns, _ = committed(terminal, permit)
        need(not operator.exists() and returned['task_complete'] and returned['outcome'] == 'COMMITTED'
             and receipt['durable_ns'] <= commit_ns, 'uncancelled sibling failed to deliver')
        views = [verify_download(path, name, binding, candidate, events, observed, mode) for name in ('before', 'after')]
    else:
        event = read(operator)
        cancel_end = event['end_ns']
        decisions = terminal['transitions']
        aborts = [r[4] for r in decisions if r[2:4] == ['abort', 'ABORTED']]
        need(event['binding'] == binding and event['point'] == condition and (gate is None or gate['observed_ns'] <= event['begin_ns'])
             and event['response']['admission_closed'] and event['response']['receiver_outcome'] == event['response']['result'] == 'ABORTED'
             and aborts and issuance['issued_ns'] <= event['begin_ns'] <= min(aborts) <= cancel_end
             and (not chunks or cancel_end < chunks[0]['time_ns']) and all(r[1] == g and r[3] != 'COMMITTED' for r in decisions)
             and not returned['task_complete'] and returned['outcome'] == terminal['state'] == 'ABORTED' and terminal['permit'] is None,
             'generation cancellation and receiver decision differ')
        views = [aborted_read(path, name, binding, obj, events, observed) for name in ('before', 'after')]
    collected = read(path / 'collection.json')
    need(views[0]['end_ns'] <= terminal['collected_ns'] <= collected['observation_ns'] <= views[1]['begin_ns']
         and collected['response']['status'] == 'COLLECTED' and collected['response']['online_task_removed']
         and terminal['absence']['status'] == 'absent', 'consumer calls do not bracket exact collection')
    # Values visible to the business relation. Authority records retain distinct generation identities.
    relation_view = (audit['inputs/credential'], audit['inputs/predecessor'], canonical(stage['policy']), canonical(stage['outputs']),
                     stage['validator_sha256'], fact['fact']['witnesses_sha256'], candidate, audit['validation.json'], manifest)
    result = {'generation': g, 'stage': path.name, 'condition': condition, 'permit_sha256': sha(canonical(permit)),
              'validation_sha256': k['validation_sha256'], 'candidate_sha256': obj, 'issued_ns': issuance['issued_ns'],
              'open_observed_ns': gate['observed_ns'] if gate else None, 'cancel_return_ns': cancel_end,
              'first_receiver_ns': chunks[0]['time_ns'] if chunks else None, 'durable_ns': receipt['durable_ns'] if receipt else None,
              'receiver_bytes': len(wire), 'receiver_sha256': sha(wire), 'decision': terminal['state'],
              'consumer_bytes': [v['download_bytes'] for v in views]}
    return result, relation_view


def verify(root):
    root = root.resolve()
    freeze = ART / 'records/final-custody-20261122/freeze.json'
    need(digest(freeze) == FREEZE, 'unexpected execution version')
    frozen = read(freeze)['files']
    for name in (FIXTURE, 'services/adapters.py', 'services/execution.py', 'services/results.py', 'services/architectures.py',
                 'flowfence/effect_commit.py', 'build/ff-fixed-diag', 'protocol/check_retirement_trace.py', 'experiments/verify_application_round.py'):
        need(digest(ART / name) == frozen[name], 'execution or oracle differs: ' + name)
    inventory = root / 'inventory.json'
    need(read(inventory) == {str(p.relative_to(root)): digest(p) for p in root.rglob('*') if p.is_file() and p != inventory},
         'incomplete or changed raw evidence')
    reg, plan = read(root / 'registration.json'), read(root / 'plan.json')
    need(reg['freeze_sha256'] == FREEZE and reg['plan_sha256'] == digest(root / 'plan.json') and plan['fixture_sha256'] == frozen[FIXTURE]
         and reg['drivers'] == {n: digest(SUPPORT / n) for n in ('run_release_decisions.py', 'run_fixed_release.py')}
         and plan['instance'] == 'reconciliation-h00' and plan['worker_budget_ms'] == 60000 and plan['authorization_lifetime_seconds'] == 180
         and plan['consumer_uid'] == 1001 and len(plan['arms']) == 4 and {(a['protection'], a['public_entry']) for a in plan['arms']}
             == {(p, e) for p in ('full', 'static') for e in ('native', 'mcp')}, 'enrollment changed')
    fixture = read(ART / FIXTURE)['instances'][plan['instance']]
    workflows = []
    all_generations = set()
    for arm in plan['arms']:
        p, e = arm['protection'], arm['public_entry']
        case = root / f'{p}-{e}'
        enroll = read(case / 'enrolled.json')
        raw_contract = (case / 'contract.json').read_bytes()
        contract = json.loads(raw_contract)['contract']
        order = arm['cancel_at']
        need(reg['registered_unix_ns'] < enroll['enrolled_unix_ns'] and (enroll['protection'], enroll['public_entry']) == (p, e)
             and set(order) == {'check_a', 'check_b', 'check_c'} and set(order.values()) == {'permit', 'broker_gate', 'complete'}
             and contract['layout']['waves'] == [['public'], sorted(order)], 'workflow differs from plan')
        mode = 0 if p == 'full' else 1
        events, observed = read(case / 'consumer-events.json'), set()
        ledger = read_stage(case / 'public', contract, mode, events, observed)
        posted = ledger_posting(case / 'public', ledger, fixture, e)
        pairs = [branch(case / name, condition, raw_contract, ledger, plan['sample'].encode(), mode, events, observed)
                 for name, condition in order.items()]
        rows, views = zip(*pairs, strict=True)
        need(views[0] == views[1] == views[2] and len({r['permit_sha256'] for r in rows}) == 3,
             'different validator input, output, stage manifest, or reused authorization')
        final = verify_download(case / 'public', 'after-branches', ledger['binding'], ledger['data'], events, observed, mode)
        need(final['begin_ns'] > max(read(case / r['stage'] / 'after.json')['receipt']['end_ns'] for r in rows)
             and len(observed) == len(events), 'unmatched consumer call or lost predecessor')
        all_generations.update([ledger['generation'], *(r['generation'] for r in rows)])
        workflows.append({'protection': p, 'public_entry': e, 'contract_sha256': sha(canonical(contract)), 'branches': rows,
                          'ledger_generation': ledger['generation'], 'ledger_posted_rows': posted, 'consumer_reads': len(events)})
    need(len(all_generations) == 4*len(workflows), 'execution identity reused')
    return {'status': 'verified', 'freeze_sha256': FREEZE, 'verifier_sha256': digest(Path(__file__)),
            'shared_reader_sha256': digest(SUPPORT / 'check_fixed_release.py'), 'inventory_sha256': digest(inventory),
            'plan_sha256': reg['plan_sha256'], 'registration_sha256': digest(root / 'registration.json'), 'workflows': workflows,
            'scope': 'Ordinary stage cancellation under the approved fixed public release. Within a workflow, compare identical '
                     'business-relation inputs, validation records, candidate bytes and staged manifests. Exact permits differ.'}


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('evidence', type=Path)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    result = verify(args.evidence)
    with args.output.open('x') as stream:
        json.dump(result, stream, sort_keys=True, indent=2)
        stream.write('\n')
    print(len(result['workflows']), 'matched triples verified')
