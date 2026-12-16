"""Join the program FD, signed retirement condition, receiver transaction and consumer business state."""
import argparse
import itertools
import json
from pathlib import Path
import sqlite3
import sys
import tarfile

from check_signed_retirement import ART, FIXTURE, FREEZE, SUPPORT, digest, load, require

sys.path[:0] = [str(ART), str(ART/'protocol'), str(ART/'experiments')]
import check_retirement_trace as trace
import verify_application_round as business


def fdinfo(path):
    fields = dict(line.split(':', 1) for line in path.read_text().splitlines())
    return int(fields['prog_id']), fields['prog_tag'].strip(), int(fields['prog_type'])


def check_consumer(folder, fixture, generation, object_sha, uid, outcome):
    files = business.unpack((folder/'consumer.tar').read_bytes())
    receipt = outcome['business']['result']
    require(receipt['generation'] == generation and receipt['object_sha256'] == object_sha == digest(folder/'consumer.tar'),
            'business receipt refers to different bytes or generation')
    if fixture['application'] == 'reconciliation':
        business.business_relation(files, fixture)
        expected = business.expected_business(fixture)[1]
        balances = [[*key, v['invoice_cents'], v['payment_cents'], v['outstanding_cents'], v['status']]
                    for key, v in sorted(expected.items())]
        db = sqlite3.connect((folder/'business.sqlite').as_uri()+'?mode=ro&immutable=1', uri=True)
        try:
            actual = db.execute('SELECT account,invoice,invoice_cents,payment_cents,outstanding_cents,status '
                                'FROM balances WHERE generation=? ORDER BY account,invoice', (generation,)).fetchall()
            ingested = db.execute('SELECT generation, object_sha256 FROM ingestions').fetchall()
            total = db.execute('SELECT count(*) FROM balances').fetchone()[0]
        finally:
            db.close()
        require(receipt['status'] == 'APPLIED' and receipt['retry'] == 'ALREADY_APPLIED'
                and ingested == [(generation, object_sha)] and total == len(expected)
                and [list(row) for row in actual] == receipt['business_rows'] == balances,
                'recomputed ledger, posted balances or idempotent retry differs')
    else:
        health = load(folder/'health.json')
        business.configuration_relation(files, fixture, health)
        response = json.loads(bytes.fromhex(receipt['actual_health_hex']))
        require(receipt['status'] == 'DEPLOYED_AND_READ' and receipt['consumer_uid'] == uid
                and receipt['tls_version'].startswith('TLS') and receipt['configuration_sha256'] == trace.sha(files['service.json'])
                and receipt['nginx_configuration_sha256'] == trace.sha(files['nginx.conf'])
                and (folder/'deployed-nginx.conf').read_bytes() == files['nginx.conf'] and response == receipt['actual_health']
                and response['configuration_sha256'] == receipt['configuration_sha256']
                and all(response['nonce'] != h['nonce'] and receipt['actual_process_pid'] != h['service_pid'] for h in health),
                'recipient deployment or fresh TLS observation differs')
    return receipt['status']


def inspect(folder, card, fixture, plan):
    api, outcome, reference = (load(folder/name) for name in ('api.json','outcome.json','reference.json'))
    require(load(folder/'enrolled.json') == card and all(outcome[k] == v for k,v in card.items())
            and outcome['status'] == 'completed' and api['task_complete'] and not outcome['cache_cold'],
            'job does not match the enrolled warm ordinary execution')
    seen = trace.cohort_case(folder)
    summary = load(folder/'terminal-summary.json')['body']
    permit, inventory = summary['permit'], summary['inventory']
    terminal = permit['body']['terminal']
    decision, manifest = trace.committed(summary, permit)
    binding = summary['binding']
    mode = 'sync' if card['signed_policy'] == 'exact' else 'async'
    require(summary['audit']['fully_read_back'] and digest(folder/'audit.tar.gz') == summary['audit']['sha256']
            == outcome['collected']['audit_sha256'], 'audit does not match the collected result')
    with tarfile.open(folder/'audit.tar.gz', 'r:gz') as archive:
        def member(name):
            raw = archive.extractfile(name).read()
            require(trace.sha(raw) == summary['audit']['members'][name], 'audit member differs: '+name)
            return raw
        contract = json.loads(member('task/public/task-contract.json'))['contract']
        stage = contract['stages']['main']
        approval = json.loads(member('task/approval.json'))
        grant = json.loads(member('task/public/grant.json'))['grant']
        derivation = json.loads(member('task/public/derivation.json'))
        budget = json.loads(member('task/public/authorization-budget.json'))
        command = json.loads(member('task/public/command.json'))
        phases = [json.loads(s) for s in member('task/public/lifecycle.jsonl').splitlines()]
        require(json.loads(member('task/public/programs.json')) == inventory and phases == load(folder/'lifecycle.json'),
                'observed inventory or event series is different from the collected execution')
        for name, content in fixture['inputs'].items():
            require(member('task/inputs/'+name) == content.encode() and trace.sha(content.encode())
                    == approval['input_sha256'][name] == contract['inputs'][stage['input_refs'][name]['input']]['sha256'],
                    'different approved input: '+name)
    k = terminal['contract']
    objhash = lambda obj: trace.sha(trace.canonical(obj))
    require(stage['application'] == approval['application'] == fixture['application'] and stage['policy'] == fixture['policy']
            and stage['retirement_before_issue'] == card['signed_policy'] and approval['engine'] == plan['engine']
            and objhash(contract) == api['contract_sha256'] == approval['contract_sha256'] == k['contract_sha256']
            == derivation['body']['contract_sha256'] and objhash(approval) == api['approval_sha256'] == terminal['approval_sha256']
            and objhash(grant) == binding['grant_sha256'] == k['grant_sha256'] and objhash(derivation) == k['derivation_sha256']
            and all(k[n] == derivation['body'][n] for n in ('stage','recipient','generation','grant_sha256','validator_sha256','relation_sha256'))
            and grant['task_id'] == binding['task_id'] and grant['recipients'] == [binding['recipient']]
            and grant['expires_unix'] == contract['expires_unix'] == permit['body']['expires_unix'] == budget['contract_expires_unix']
            and budget['execution_timeout_ms'] == plan['execution_ms'] and budget['grant_lifetime_seconds'] == plan['authorization_seconds'],
            'contract, derived grant, permit or original budgets differ')
    require(command[command.index('--retirement')+1] == mode == api['retirement'] and seen['uid'] == plan['uid']
            and terminal['custody']['holder'] == ('launcher' if mode == 'sync' else 'reclaimer'), 'different launcher or holder')
    program, = [r for r in inventory['programs'] if r['name'] == plan['program']]
    identity = (program['id'], program['tag'], program['type'])
    require(fdinfo(folder/'fd-at-open.txt') == fdinfo(folder/'fd-before-close.txt') == identity
            and reference['program'] == program and reference['scope'] == inventory['scope']
            and reference['generation'] == seen['generation'] and reference['uid'] == inventory['uid']
            and reference['pid'] == terminal['custody']['pid'] == inventory['pid'] == int(reference['reserved_for']),
            'kernel FD or UID reservation differs from its launching generation')
    times = {r['phase']:r['time_ns'] for r in phases}
    require(times['RUNNING'] <= reference['opened_ns'] < times['STOPPING'] < reference['retiring_ns'] == times['RETIRING']
            and reference['release_scheduled_ns'] == times['RETIRING'] + card['delay_ms'] * 1_000_000
            and reference['release_scheduled_ns'] <= reference['sample_begin_ns'] <= reference['sample_end_ns']
            <= reference['close_begin_ns'] <= reference['close_end_ns']
            and reference['close_begin_ns'] <= seen['retired_ns'], 'reference lifetime or release intervention differs')
    business_status = check_consumer(folder, fixture, seen['generation'], manifest['object_sha256'], plan['recipient_uid'], outcome)
    download = outcome['download']['result']
    require(outcome['end_ns'] <= download['begin_ns'] <= download['end_ns'] <= outcome['business']['begin_ns']
            <= outcome['business']['end_ns'] < outcome['gc_begin_ns'], 'independent consumer/process ordering differs')
    return dict(**card, case=folder.name, generation=seen['generation'], uid=seen['uid'], program_id=program['id'],
                object_sha256=manifest['object_sha256'], business=business_status, bound_ns=seen['bound_ns'],
                reference_opened_ns=reference['opened_ns'], retiring_ns=reference['retiring_ns'],
                reservation_sample_ns=reference['sample_begin_ns'], close_begin_ns=reference['close_begin_ns'],
                close_end_ns=reference['close_end_ns'], retired_ns=seen['retired_ns'], permit_ns=terminal['issued_ns'],
                commit_ns=decision, download_end_ns=download['end_ns'], business_end_ns=outcome['business']['end_ns'])


def verify(root):
    manifest = ART/'records/final-custody-20261122/freeze.json'
    require(digest(manifest) == FREEZE, 'production freeze changed')
    sources = load(manifest)['files']
    for name in (FIXTURE, 'experiments/final_service_cost.py', 'experiments/verify_application_round.py',
                 'protocol/check_retirement_trace.py','services/execution.py','services/application_consumer.py',
                 'scripts/program_retirement.py','scripts/lifecycle_protocol.py','build/ff-run','build/flowfence.bpf.o'):
        require(digest(ART/name) == sources[name], 'frozen source differs: '+name)
    inventory = load(root/'evidence-hashes.json')
    require(inventory == {str(p.relative_to(root)):digest(p) for p in root.rglob('*') if p.is_file()
                          and p != root/'evidence-hashes.json'}, 'original evidence inventory differs')
    reg, plan = load(root/'registration.json'), load(root/'plan.json')
    require(reg['freeze_sha256'] == FREEZE and digest(root/'plan.json') == reg['plan_sha256']
            and digest(root/'driver.py') == reg['driver_sha256'] == digest(SUPPORT/'run_reference_delivery.py')
            and reg['enrollment_service_sha256'] == digest(SUPPORT/'run_signed_retirement.py')
            and reg['fixture_sha256'] == sources[FIXTURE] and plan['engine'] == 'native' and plan['protection'] == 'Full'
            and plan['service_default'] == 'async' and plan['execution_ms'] == 60000 and plan['authorization_seconds'] == 180,
            'enrollment, implementation or registered budgets differ')
    cases = [(c['block'], c['instance'], c['signed_policy'], c['delay_ms']) for c in plan['cards']]
    if plan['pilot']:
        require(cases == [(0,'configuration-h00','fenced-handoff',3000),(0,'reconciliation-h00','exact',3000)], 'pilot differs')
    else:
        cells = set(itertools.product((1,2),('configuration-h00','reconciliation-h00'),('exact','fenced-handoff'),(0,3000)))
        require(len(cases) == len(cells) and set(cases) == cells
                and [r[1:] for r in cases[:8]] == [r[1:] for r in reversed(cases[8:])], 'balanced enrollment differs')
    fixtures = load(ART/FIXTURE)['instances']
    rows = [inspect(root/f'{i:04d}', card, fixtures[card['instance']], plan) for i,card in enumerate(plan['cards'],1)]
    require(len({r['generation'] for r in rows}) == len(rows) and all(reg['registered_ns'] < r['bound_ns'] for r in rows)
            and all(a['uid'] == b['uid'] and a['retired_ns'] <= b['bound_ns'] for a,b in zip(rows,rows[1:])),
            'registration, distinct executions, or ordered reuse differs')
    return dict(status='verified', freeze_sha256=FREEZE, pilot=plan['pilot'], kernel=reg['kernel'],
                verifier_sha256=digest(Path(__file__)), driver_sha256=reg['driver_sha256'],
                enrollment_service_sha256=reg['enrollment_service_sha256'], registration_sha256=digest(root/'registration.json'),
                inventory_sha256=digest(root/'evidence-hashes.json'), rows=rows)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('root', type=Path)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    report = verify(args.root.resolve())
    with args.output.open('x') as stream:
        json.dump(report, stream, sort_keys=True, indent=2)
        stream.write('\n')
    print(f"Verified {len(report['rows'])} signed executions, diagnostic references and recipient outcomes")
