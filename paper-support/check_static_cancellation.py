"""Read authenticated staging and independent consumer bytes across ordinary operator cancellation."""
import argparse
import hashlib
import json
from pathlib import Path
import sys

ART = Path(__file__).resolve().parents[1]/'artifacts'
sys.path.insert(0, str(ART/'experiments'))
from contract_oracle import j, need, sha, signed
from verify_effect_round import effects

VERSION = '1e9a78dd3772c1b0fdfb3f4cff420a7a954e73a1f2d7d3ac8dc8e5e3136fb137'
PLAN = 'beba2d5801424ee1a5f1bd5b4ab5e83c87fae0296d33665fea1a88609a8323f0'
DRIVER = 'f4270d4d196fed367fcc96b599288c99a44ef70153cb2e643f6f0d008016365f'


def digest(path):
    with path.open('rb') as stream:
        return hashlib.file_digest(stream, 'sha256').hexdigest()


def recipient(subject, row, point, event, binding, key):
    file = subject/'client'/(point+'.tar')
    client = row[point+'_gc']
    receipt = client['receipt']
    body = signed(client['capability'], 'body', key, b'consumer\0')
    need(client['returncode'] == 0 and body['generation'] == binding['generation'] and body['recipient'] == binding['recipient']
         and client['argv'][:4] == ['sudo','-n','-u','#1001'], 'consumer identity or generation differs')
    need(json.loads(bytes.fromhex(event['request_hex'])) == client['capability']
         and event['metadata'] == receipt['metadata'], 'receiver and consumer observations differ')
    data = file.read_bytes()
    need(len(data) == receipt['download_bytes'] == event['metadata']['bytes'] and
         sha(data) == receipt['download_sha256'] == event['served_sha256'], 'bytes differ at independent consumer')
    return {'decision': receipt['metadata']['status'], 'read_bytes': len(data), 'read_sha256': sha(data),
            'read_begin_ns': receipt['begin_ns'], 'read_end_ns': receipt['end_ns']}


def inspect(root, row):
    case = row['case']
    folder = root/row['target']
    need(j(folder/'outcome.json') == row, 'reported subject changed')
    base = {'entry': case['entry'], 'protection': case['protection'], 'scenario': case['scenario'],
            'child_status': row['status']}
    if row['status'] != 0 or 'error' in row:
        return base | {'observation': 'incomplete', 'error': row.get('error','child failed')}

    evidence = folder/'evidence'
    phase = evidence/'public'
    control = folder/'control'
    permit_key = (control/'permit.key').read_bytes()
    gate_observation = j(folder/'cancel.json')
    gate = gate_observation['gate']
    binding = j(phase/'binding.json')
    generation = binding['generation']
    registration = j(folder/'prepared.json')
    approval = j(evidence/'approval.json')
    result = j(folder/'execution-result.json')
    stage = gate_observation['result']['stages']['main']
    close = stage['close']
    recovery = row['recovery']
    decision = recovery['result']
    observed = effects(evidence, control, complete=decision == 'COMMITTED')
    need(registration['generation'] == generation and registration['contract'] == j(phase/'task-contract.json') and
         approval['contract_sha256'] == gate['contract_sha256'] == gate_observation['result']['contract_sha256'] and
         approval['engine'] == case['entry'] and approval['application'] == 'configuration', 'registered task or entry differs')
    budget = j(phase/'authorization-budget.json')
    need(budget['execution_timeout_ms'] == 60000 and budget['grant_lifetime_seconds'] == 180 and
         gate['expires_unix'] == budget['expires_unix'] <= budget['contract_expires_unix'], 'budget changed')
    need(gate['source']['domain']['mode'] == j(phase/'state.json')['mode'] == j(phase/'sealed-state.json')['state']['mode'] == 1 and
         result['retirement'] == 'sync' and gate['operation']['kind'] == 'artifact.stage', 'different protected path')
    need(result['binding'] == observed['binding'] == binding == gate['binding'] and generation == stage['generation'],
         'execution, close and request belong to different generations')
    candidates = [p for p in (phase/'effects').glob('*.accepted.json') if j(p) == gate]
    need(len(candidates) == 1, 'no unique admission record for cancellation')
    path, = candidates
    done = j(path.with_name(path.name.replace('.accepted.', '.done.')))
    admitted_body = bytes.fromhex(j(path.with_name(path.name.replace('.accepted.', '.object.')))['request_hex'])
    need(stage['admission_closed'] and close['owner_pid'] == gate['source']['identity']['pid'] and
         close['closed'] == 1 and close['close_error'] == 0, 'operator close not bound to native holder')

    archive = control/'catalog/archive'/generation[:2]/(generation+'.json')
    summary = signed(j(archive), 'body', permit_key, b'summary\0')
    collected = row['collection']
    need(summary['binding'] == binding and summary['effects'] == observed['custody'] == recovery['effects'] and
         collected['status'] == 'COLLECTED' and collected['runtime_records_removed'] and
         collected['generation'] == generation and collected['state'] == summary['state'] == decision,
         'recovery or archived decision/custody differs')
    need(digest(archive.with_suffix('.tar.gz')) == summary['audit']['sha256'] == collected['audit_sha256'],
         'collection archive binding differs')
    events = j(folder/'consumer-events.json')
    need(len(events) == 2, 'missing independent receiver observations')
    before, after = (recipient(folder, row, point, event, binding, permit_key)
                     for point, event in zip(('before','after'), events))
    need(before['read_end_ns'] <= summary['collected_ns'] <= after['read_begin_ns'], 'reader observations do not bracket collection')
    times = {'accepted_ns': gate['accepted_ns'], 'receiver_cancel_return_ns': stage['receiver_return_ns'],
             'close_request_ns': close['closed_ns'], 'cancel_finished_ns': gate_observation['finished_ns'],
             'transport_begin_ns': done.get('transport_begin_ns'), 'request_finished_ns': done['finished_ns'],
             'collected_ns': summary['collected_ns']}
    need(times['accepted_ns'] <= times['receiver_cancel_return_ns'] <= times['cancel_finished_ns'] and
         times['accepted_ns'] <= times['close_request_ns'] <= times['cancel_finished_ns'], 'cancel was not invoked on an admitted request')
    file = evidence/'received/object.bin'
    receipt_file = evidence/'received/authenticated-receipt.json'
    data = file.read_bytes() if file.exists() else None
    times['durable_ns'] = None
    if receipt_file.exists():
        receipt = j(receipt_file)
        credential_ref = gate['operation']['credential']['reference']
        credential = j(control/'credentials'/(credential_ref+'.json'))
        need(receipt['credential_sha256'] == sha(credential['token'].encode()), 'endpoint authentication differs')
        need(data is not None and data == admitted_body and receipt['generation'] == generation and receipt['authenticated'] and
             receipt['listener_inode'] == gate['target_listener_inode'] and len(data) == receipt['bytes'] and
             sha(data) == gate['request_sha256'] == receipt['sha256'], 'durably stored bytes differ from admitted request')
        times['durable_ns'] = receipt['durable_ns']
        if done['outcome'] == 'RECEIVED':
            need(times['accepted_ns'] <= times['transport_begin_ns'] <= times['durable_ns'] <= times['request_finished_ns'],
                 'stored operation and reported receipt clocks differ')
    substantiated = (stage['receiver_outcome'] == decision == before['decision'] == after['decision'] == 'ABORTED'
                     and before['read_bytes'] == after['read_bytes'] == 0)
    return base | {'observation': 'verified', 'kernel_mode': gate['source']['domain']['mode'], 'generation': generation,
                   'actual_business': decision, 'receiver_on_cancel': stage['receiver_outcome'], 'request_outcome': done['outcome'],
                   'staged_bytes': len(data) if data is not None else None, 'staged_sha256': sha(data) if data is not None else None,
                   'accepted_before_cancel_before_durable': times['durable_ns'] is not None and
                   times['accepted_ns'] < times['cancel_finished_ns'] < times['durable_ns'],
                   'transport_after_cancel_return': times['transport_begin_ns'] is not None and times['cancel_finished_ns'] < times['transport_begin_ns'],
                   'abort_and_zero_bytes_on_both_reads': substantiated, 'before_gc': before, 'after_gc': after, 'clocks': times}


def verify(root):
    manifest = ART/'records/final-custody-20261122/freeze.json'
    reg = j(root/'registration.json')
    need(digest(manifest) == reg['freeze_sha256'] == VERSION and digest(root/'plan.json') == reg['plan_sha256'] == PLAN and
         digest(root/'driver.py') == reg['driver_sha256'] == DRIVER, 'frozen code or registration changed')
    frozen = j(manifest)['files']
    for path in ('experiments/contract_oracle.py','experiments/verify_effect_round.py','experiments/effect_round.py','services/architectures.py'):
        need(digest(ART/path) == frozen[path], 'frozen source changed: '+path)
    index = j(root/'evidence-hashes.json')
    actual = {str(p.relative_to(root)) for p in root.rglob('*') if p.is_file() and p != root/'evidence-hashes.json'}
    need(set(index) == actual, 'raw inventory incomplete')
    for rel, value in index.items():
        need(digest(root/rel) == value, 'raw file changed: '+rel)
    expected = [{'scenario':'cancel_after_accept', 'protection':'static', 'entry':entry} for entry in ('native','mcp')]
    plan = j(root/'plan.json')
    report = j(root/'report.json')
    need(report['kernel'] == '6.17.0-35-generic' and report['source_unchanged'] and
         plan['schedule'] == [r['case'] for r in report['rows']] == expected, 'enrollment differs')
    rows = [inspect(root,row) for row in report['rows']]
    return {'status':'verified', 'cases':len(rows), 'freeze_sha256':VERSION, 'plan_sha256':PLAN, 'driver_sha256':DRIVER,
            'registration_sha256':digest(root/'registration.json'), 'verifier_sha256':digest(Path(__file__)),
            'inventory_sha256':digest(root/'evidence-hashes.json'), 'kernel': report['kernel'], 'rows':rows,
            'scope':'One ordinary operator cancellation per entry after accepted public staging under compact static protection.'}


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('root',type=Path)
    parser.add_argument('--output',type=Path,required=True)
    args = parser.parse_args()
    if args.output.resolve().is_relative_to(args.root.resolve()):
        parser.error('place the new summary outside the raw archive')
    result = verify(args.root.resolve())
    with args.output.open('x') as stream:
        json.dump(result,stream,sort_keys=True,indent=2)
        stream.write('\n')
    print(f"Verified {result['cases']} enrolled static cancellation observations")
