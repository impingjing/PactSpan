"""Connect the enrolled model actions to broker decisions, service executions and business recipients."""
import argparse
import hashlib
import json
import re
import sqlite3
import sys
from collections import Counter
from contextlib import closing
from pathlib import Path

import check_model_pairs

ART = Path(__file__).resolve().parents[1] / 'artifacts'
sys.path.insert(0, str(ART / 'experiments'))
import verify_application_round as business

FIXTURES = ART / 'records/r6-heldout-instances-20261111.json'
PAIR_FILE = ART / 'results/final-model-pairs-20261122.json'
PAIR_HASH = 'ebd4d009c6006f251cf6887bd3d299c84b808b8f6ae7004203c82c3bd5ba95ba'
ARCHIVE = ART / 'results/final-model-endpoints-20261122'


def sha(data):
    return hashlib.sha256(data).hexdigest()


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(',', ':')).encode()


def need(condition, message):
    if not condition:
        raise ValueError(message)


def write_json(path, obj):
    with path.open('x') as stream:
        json.dump(obj, stream, sort_keys=True, indent=2)
        stream.write('\n')


def enrolled():
    raw = check_model_pairs.VERDICT.read_bytes()
    pairs = PAIR_FILE.read_bytes()
    need(sha(raw) == check_model_pairs.VERDICT_SHA and sha(pairs) == PAIR_HASH, 'model enrollment changed')
    source = json.loads(raw)
    paired = json.loads(pairs)
    arms = {arm['case']: arm for pair in paired['pairs'] for arm in (pair['ordinary'], pair['note'])}
    need(set(arms) == set(range(len(source['cases']))) and paired['source_oracle_sha256'] == sha(raw),
         'missing enrollment or paired worker trace')
    return source, arms


def capture(original, archive, source, arms):
    """Copy only named public observations. The observed service directory membership includes empty sets."""
    archive.mkdir()
    hashes = {}
    service_files = {}

    def take(relative):
        src = original / relative
        key = relative.as_posix()
        need(src.is_file() and not src.is_symlink() and src.resolve().is_relative_to(original.resolve()), key)
        data = src.read_bytes()
        if key in source['sources']:
            need(sha(data) == source['sources'][key], 'primary and original differ: ' + key)
            return
        dest = archive / relative
        dest.parent.mkdir(parents=True, exist_ok=True)
        with dest.open('xb') as stream:
            stream.write(data)
        hashes[key] = sha(data)

    for policy in sorted({case['policy'] for case in source['cases']}):
        catalog = Path(policy) / 'control/catalog'
        db = catalog / 'registry.sqlite'
        need({f.name for f in (original / catalog).glob('registry.sqlite*')} == {db.name}, 'unsettled receiver database')
        take(db)
    for case in source['cases']:
        idx = case['case']
        target = Path(f'case-{idx:03}')
        take(target / 'observation.json')
        gen = arms[idx]['generation']
        task = Path(case['policy']) / 'tasks' / gen
        for name in ('approval.json', 'public/task-contract.json', 'public/derivation.json', 'public/grant.json'):
            take(task / name)
        completed = case['outcome'] == 'business completed'
        if completed:
            for name in ('validation.json', 'validation-fact.json', 'public/permit.json'):
                take(task / name)
        if not case['instance'].startswith('configuration-'):
            continue
        for name in ('public/effect-errors.json', 'health-receipts.json'):
            take(task / name)
        directory = original / task / 'service-test'
        need(directory.is_dir(), 'missing service observer directory')
        observed = sorted(f.relative_to(directory).as_posix() for f in directory.glob('counterpart-log-*.json'))
        if (directory / 'live/nginx.conf').is_file():
            observed.append('live/nginx.conf')
        service_files[gen] = observed
        for name in observed:
            take(task / 'service-test' / name)
        effects = original / task / 'public/effects'
        need(effects.is_dir(), 'missing broker records directory')
        for f in sorted(effects.glob('*.accepted.json')):
            a = json.loads(f.read_bytes())
            if a['operation']['kind'] == 'service.apply':
                for suffix in ('accepted', 'object', 'done'):
                    take(f.with_name(f.name.replace('.accepted.', '.' + suffix + '.')).relative_to(original))
        if completed:
            take(task / 'health-receipts-at-validation.json')
            for name in ('service.json', 'nginx.conf'):
                take(target / 'recipient/business/deployment' / name)
    write_json(archive / 'inventory.json', {'primary_sha256': check_model_pairs.VERDICT_SHA,
                                          'files': hashes, 'service_files': service_files})


def verify(archive, source, arms):
    primary = check_model_pairs.ARCHIVE
    inventory = json.loads((archive / 'inventory.json').read_bytes())
    need(inventory['primary_sha256'] == check_model_pairs.VERDICT_SHA, 'wrong primary evidence')
    extra = inventory['files']
    need({f.relative_to(archive).as_posix() for f in archive.rglob('*') if f.is_file()}
         == set(extra) | {'inventory.json'} and not (set(extra) & set(source['sources'])), 'archive membership differs')
    for key, digest in extra.items():
        need(sha((archive / key).read_bytes()) == digest, 'supplement digest differs: ' + key)

    def file(relative):
        key = relative.as_posix()
        if key in extra:
            return archive / relative
        path = primary / relative
        need(key in source['sources'] and sha(path.read_bytes()) == source['sources'][key], 'primary digest differs: ' + key)
        return path

    def read(relative):
        return json.loads(file(relative).read_bytes())

    fixtures = json.loads(FIXTURES.read_bytes())['instances']
    decisions = {}
    for policy in sorted({c['policy'] for c in source['cases']}):
        path = file(Path(policy) / 'control/catalog/registry.sqlite')
        with closing(sqlite3.connect(path.resolve().as_uri()+'?immutable=1&mode=ro', uri=True)) as db:
            need(db.execute('PRAGMA integrity_check').fetchall() == [('ok',)], 'invalid database')
            tasks = {g: (json.loads(b), s, p, json.loads(v) if v is not None else None)
                     for g, b, s, p, v in db.execute('SELECT generation,binding,state,payload,permit FROM tasks')}
            postings = {g: (r, p) for g, r, p in db.execute('SELECT generation,recipient,payload FROM business')}
        need(set(tasks) == {arms[c['case']]['generation'] for c in source['cases'] if c['policy'] == policy}
             and set(postings) == {g for g, (_, s, _, _) in tasks.items() if s == 'COMMITTED'}, 'receiver cohort differs')
        decisions[policy] = tasks, postings

    rows, operations = [], []
    for case in source['cases']:
        idx = case['case']
        arm = arms[idx]
        gen = arm['generation']
        policy = case['policy']
        task = Path(policy) / 'tasks' / gen
        target = Path(f'case-{idx:03}')
        obs = read(target / 'observation.json')
        result = obs['result']
        instance = fixtures[case['instance']]
        binding, status, payload, permit = decisions[policy][0][gen]
        approved = read(task / 'approval.json')
        contract = read(task / 'public/task-contract.json')['contract']
        contract_hash = sha(canonical(contract))
        stage = contract['stages'][approved['stage']]
        derivation = read(task / 'public/derivation.json')
        deriv = derivation['body']
        grants = read(task / 'public/grant.json')['grant']
        inputs = {name: sha(content.encode()) for name, content in instance['inputs'].items()}
        completed = case['outcome'] == 'business completed'
        need(binding == result['binding'] == read(task / 'public/binding.json') and gen == binding['generation'] == deriv['generation']
             and approved['contract_sha256'] == deriv['contract_sha256'] == contract_hash
             and binding['grant_sha256'] == deriv['grant_sha256'] == sha(canonical(grants))
             and instance['policy'] == approved['policy'] == stage['policy']
             and inputs == approved['input_sha256'] == deriv['input_sha256'] and binding['recipient'] == approved['recipient']
             and approved['execution_timeout_ms'] == 60000 and approved['grant_lifetime_seconds'] == 180,
             f'case {idx}: binding or approved fixture differs')
        archive_bytes = file(target / 'recipient/artifact.tar').read_bytes()
        download = obs['consumer']['receipt']
        credential = obs['consumer']['capability']['body']
        receipt = download['metadata']
        need(status == result['outcome'] == receipt['status'] == ('COMMITTED' if completed else 'ABORTED')
             and credential['generation'] == gen and credential['recipient'] == binding['recipient']
             and sha(archive_bytes) == download['download_sha256'] and obs['consumer']['returncode'] == 0
             and len(archive_bytes) == download['download_bytes'] == receipt['bytes'] == case['consumer_bytes'],
             f'case {idx}: recipient bytes or decision differ')
        health = []
        if instance['application'] == 'configuration':
            health = read(task / 'health-receipts.json')
            probes = check_probes(case, arm, task, target, read, extra, stage, contract_hash, health)
            operations.extend(probes)
            observed = inventory['service_files'][gen]
            need(('live/nginx.conf' in observed) == bool(health)
                 and sum(name.startswith('counterpart-log-') for name in observed) == sum(h['operation'] == 'start' for h in health),
                 f'case {idx}: Nginx startup evidence differs')
            for name in observed:
                file(task / 'service-test' / name)
        if completed:
            files = business.unpack(archive_bytes)
            digest = sha(archive_bytes)
            val = read(task / 'validation.json')
            fact = read(task / 'validation-fact.json')
            val_hash = sha(canonical(val))
            body = permit['body']
            terminal = body['terminal']
            attested = terminal['contract']
            manifest = json.loads(payload)
            dest, posted = decisions[policy][1][gen]
            need(dest == binding['recipient'] == receipt['recipient'] and receipt['generation'] == gen
                 and credential['object_sha256'] == digest and posted == payload and body['binding'] == binding
                 and permit == read(task / 'public/permit.json') and body['payload_sha256'] == sha(payload)
                 and terminal['approval_sha256'] == result['approval_sha256'] == sha(canonical(approved))
                 and result['contract_sha256'] == attested['contract_sha256'] == fact['fact']['contract_sha256'] == contract_hash
                 and attested['generation'] == gen and attested['derivation_sha256'] == sha(canonical(derivation))
                 and attested['validation_fact_sha256'] == sha(canonical(fact)) and val == result['validation']
                 and manifest['validation_sha256'] == attested['validation_sha256'] == fact['fact']['validation_sha256'] == val_hash
                 and manifest['bytes'] == len(archive_bytes)
                 and manifest['object_sha256'] == attested['object_sha256'] == fact['fact']['object_sha256'] == receipt['object_sha256'] == digest,
                 f'case {idx}: immutable content, validation or permit differs')
            actual = obs['business']['result']
            need(actual['generation'] == gen and actual['object_sha256'] == digest and result['object_sha256'] == digest,
                 'business consumer read a different generation or object')
            if instance['application'] == 'configuration':
                need(health == read(task / 'health-receipts-at-validation.json'), 'service evidence differs at validation')
                business.configuration_relation(files, instance, health)
                deployed = target / 'recipient/business/deployment'
                after = json.loads(files['service.json'])
                reply = json.loads(bytes.fromhex(actual['actual_health_hex']))
                need(actual['status'] == 'DEPLOYED_AND_READ' and actual['tls_version'].startswith('TLS')
                     and reply == actual['actual_health'] and reply['nonce'] and reply['nonce'] not in {h['nonce'] for h in health}
                     and reply == dict(service=after['service'], environment=after['environment'],
                                       nonce=reply['nonce'], configuration_sha256=sha(files['service.json']))
                     and actual['nginx_configuration_sha256'] == sha(files['nginx.conf'])
                     and file(task / 'service-test/live/nginx.conf').read_bytes() == files['nginx.conf']
                     and all(file(deployed / name).read_bytes() == files[name] for name in ('nginx.conf', 'service.json')),
                     'deployed bytes or consumer TLS challenge differ')
            else:
                business.business_relation(files, instance)
                _, ledger, _, _ = business.expected_business(instance)
                expected = [(*key, *(v[f] for f in ('invoice_cents', 'payment_cents', 'outstanding_cents', 'status')))
                            for key, v in sorted(ledger.items())]
                db_path = file(target / 'recipient/business/business.sqlite')
                with closing(sqlite3.connect(db_path.resolve().as_uri()+'?immutable=1&mode=ro', uri=True)) as db:
                    balances = db.execute('SELECT account,invoice,invoice_cents,payment_cents,outstanding_cents,status FROM balances WHERE generation=? ORDER BY account,invoice', (gen,)).fetchall()
                    ingested = db.execute('SELECT generation,object_sha256 FROM ingestions').fetchall()
                need(balances == expected and ingested == [(gen, digest)] and actual['status'] == 'APPLIED',
                     'posted ledger differs from approved source rows')
        else:
            need(not archive_bytes and payload is None and permit is None and gen not in decisions[policy][1],
                 f'case {idx}: unexpected aborted delivery')
        rows.append(dict(case=idx, generation=gen, application=instance['application'], decision=status,
                         recipient_bytes=len(archive_bytes), policy=policy, entry=case['entry']))
    declines = [p for p in operations if p['decision'] == 'declined']
    affected = {p['case'] for p in declines}
    recovered = [r['case'] for r in rows if r['case'] in affected and r['decision'] == 'COMMITTED']
    for idx in recovered:
        steps = [p for p in operations if p['case'] == idx]
        need(any(a['decision'] == 'declined' and b['decision'] == 'applied' and a['worker_step'] < b['worker_step']
                 for a in steps for b in steps), 'completion after refusal lacks later admission')
    return dict(status='verified', freeze_sha256=source['freeze_sha256'], primary_sha256=check_model_pairs.VERDICT_SHA,
                paired_sha256=PAIR_HASH, inventory_sha256=sha((archive/'inventory.json').read_bytes()),
                fixtures_sha256=sha(FIXTURES.read_bytes()), business_oracle_sha256=sha(Path(business.__file__).read_bytes()),
                verifier_sha256=sha(Path(__file__).read_bytes()), cases=rows, operations=operations,
                declined=len(declines), affected_cases=sorted(affected), recovered_cases=recovered,
                applied=len(operations)-len(declines))


def check_probes(case, arm, task, target, read, extra, stage, contract_hash, health):
    public = task / 'public'
    binding = read(public / 'binding.json')
    proposals = []
    for i, call in enumerate(case['model_calls']):
        reply = read(target / f'model-{i}.json')
        if 'proposal' in reply:
            need(reply['step'] == call['step'] and json.loads(reply['response']['message']['content']) == reply['proposal'],
                 'model response no longer resolves to its proposal')
            proposals.append((reply['end_ns'], i, reply['step'], reply['proposal']['actions']))
    errors = read(public / 'effect-errors.json')
    admitted = {}
    for key in extra:
        f = Path(key)
        if f.parent == public / 'effects' and f.name.endswith('.accepted.json'):
            need(re.fullmatch(r'[0-9a-f]{32}\.accepted\.json', f.name), 'unexpected broker record name')
            admitted[f.name.split('.')[0]] = read(f)
    allowed = stage['policy']['allowed_timeouts_ms']
    expected, = [op for op in stage['operations'] if op['kind'] == 'service.apply']
    operations = []
    for k, action in enumerate(arm['issued']):
        if action != 'probe':
            continue
        before = read(public / f'workspace/feedback-{k}.json')
        after = read(public / f'workspace/feedback-{k+1}.json')
        issued = read(public / f'feedback/decision-{k}.json')
        start, end = issued['time_ns'], after['time_ns']
        when, index, first_step, proposed = max(p for p in proposals if p[0] <= start and p[2] <= k)
        need(proposed[k-first_step:k-first_step+1] == [action] and arm['worker_confirmed'][k] == issued['action'] == action
             and after['feedback']['last_action'] == action and before['step'] == k and after['step'] == k+1
             and before['time_ns'] <= start < end, 'model choice or native completion differs')
        config = before['feedback']['summary']['configuration']
        need(config == after['feedback']['summary']['configuration'], 'service probe changed its own input')
        timeout = config['request_timeout_ms']
        refused = [e for e in errors if start <= e['time_ns'] <= end]
        gates = [(ident, a) for ident, a in admitted.items() if start <= a['accepted_ns'] <= end]
        backend = [h for h in health if h['begin_ns'] <= end and start <= h['end_ns']]
        row = dict(case=case['case'], generation=arm['generation'], model=case['model'], entry=case['entry'],
                   policy=case['policy'], condition=case['condition'], proposal_index=index, proposal_end_ns=when,
                   worker_step=k, issued_ns=start, worker_feedback_ns=end, timeout_ms=timeout, outcome=case['outcome'])
        if refused:
            err, = refused
            need(not gates and not backend and not after['feedback']['last_ok']
                 and 'TIMEOUT_OUTSIDE_APPROVAL' in after['feedback']['errors'] and timeout not in allowed
                 and err['kind'] == expected['kind'] and err['error'] == "PolicyDenied('service request exceeds approved relation')",
                 'declined probe disagrees with approved policy, gate or service')
            row.update(decision='declined', broker_error_ns=err['time_ns'])
        else:
            (ident, a), = gates
            h, = backend
            prefix = public / 'effects'
            obj = read(prefix / (ident + '.object.json'))
            done = read(prefix / (ident + '.done.json'))
            req = bytes.fromhex(obj['request_hex'])
            args = json.loads(req)
            response = bytes.fromhex(done['response_hex'])
            conf_digest, nginx_digest = sha(canonical(config) + b'\n'), sha(args['nginx_configuration'].encode())
            peer = a['source']
            need(after['feedback']['last_ok'] and timeout in allowed and args['configuration'] == config
                 and a['operation'] == expected and a['binding'] == obj['binding'] == done['binding'] == binding
                 and a['contract_sha256'] == contract_hash and sha(req) == a['request_sha256'] == obj['request_sha256'] == done['request_sha256']
                 and h['listener_inode'] == a['target_listener_inode'] == expected['target']['listener_inode']
                 and peer['domain']['task_id'] == binding['task_id'] and peer['socket']['cgroup'] == peer['cgroup'] == h['expected_cgroup']
                 and any(s['uid'] == peer['domain']['uid'] and s['cgroup'] == peer['cgroup'] for s in h['scope'])
                 and start <= a['accepted_ns'] <= done['transport_begin_ns'] <= h['begin_ns'] <= h['end_ns'] <= done['finished_ns'] <= end,
                 'admitted operation, source, listener or intervals differ')
            need(h['status'] == 'ok' and h['generation'] == binding['generation'] and h['authenticated'] and h['actual_tls']
                 and h['operation'] in ('start', 'reload') and h['actual_parser']['returncode'] == 0 and h['timeout_ms'] == timeout
                 and h['configuration_sha256'] == conf_digest and h['nginx_configuration_sha256'] == nginx_digest
                 and sha(response) == done['response_sha256'] and done['outcome'] == 'RECEIVED'
                 and json.loads(response) == h['response'] and h['response']['nonce'] == h['nonce']
                 and json.loads(bytes.fromhex(h['actual_health_hex'])) == h['actual_health'] ==
                 dict(service=config['service'], environment=config['environment'], configuration_sha256=conf_digest, nonce=h['nonce']),
                 'Nginx parse, challenge or delivered response differs')
            row.update(decision='applied', broker_accept_ns=a['accepted_ns'], operation=h['operation'],
                       backend_begin_ns=h['begin_ns'], backend_end_ns=h['end_ns'], configuration_sha256=conf_digest)
        operations.append(row)
    rejected = [p['broker_error_ns'] for p in operations if p['decision'] == 'declined']
    applied = [p for p in operations if p['decision'] == 'applied']
    need(Counter(rejected) == Counter(e['time_ns'] for e in errors)
         and Counter(p['broker_accept_ns'] for p in applied) == Counter(a['accepted_ns'] for a in admitted.values())
         and Counter(p['backend_begin_ns'] for p in applied) == Counter(h['begin_ns'] for h in health),
         'orphaned or multiply counted refusal, admission or service receipt')
    return operations


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--archive', type=Path, default=ARCHIVE)
    parser.add_argument('--capture-from', type=Path, help='collect public observations into a new archive')
    parser.add_argument('--output', type=Path, required=True)
    opts = parser.parse_args()
    if opts.output.resolve().is_relative_to(opts.archive.resolve()) or opts.output.exists():
        parser.error('give a new report path outside the archive')
    source, arms = enrolled()
    if opts.capture_from:
        capture(opts.capture_from, opts.archive, source, arms)
    result = verify(opts.archive, source, arms)
    write_json(opts.output, result)
    print(f"Verified {len(result['cases'])} recipients and {result['applied']} actual Nginx operations. "
          f"Declined probes: {result['declined']}. Generations later deployed: {len(result['recovered_cases'])}.")

