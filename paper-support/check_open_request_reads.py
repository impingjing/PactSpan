"""Read consumer/endpoint exchanges that completed after cancellation while staging remained outstanding."""
import argparse
import hashlib
import json
from pathlib import Path

from check_recipient_timeline import ART, FREEZE, digest, need, read


ORIGINAL = ART/'results/final-recipient-timeline-20261122-oracle.json'
ORIGINAL_SHA = '901eb8c967389347cd6318e3ef416b212049ff1cd24a633ac94b61afa3d61b2c'


def verify(root):
    previous = read(ORIGINAL)
    need(digest(ORIGINAL) == ORIGINAL_SHA and previous['freeze_sha256'] == FREEZE and not previous['pilot']
         and digest(root/'evidence-hashes.json') == previous['inventory_sha256'], 'subscription or raw archive differs')
    manifest = read(root/'evidence-hashes.json')
    rows = []
    for case in previous['rows']:
        if case['decision'] != 'cancel':
            continue
        folder = root/case['case']

        def raw(name):
            path = folder/name
            data = path.read_bytes()
            need(hashlib.sha256(data).hexdigest() == manifest[str(path.relative_to(root))], 'raw input differs: ' + name)
            return data

        last = case['clocks']
        cancel = json.loads(raw('cancel.json'))
        summary = json.loads(raw('terminal-summary.json'))['body']
        generation = case['generation']
        need(cancel['finished_ns'] == last['cancel_return_ns'] and cancel['gate']['accepted_ns'] == last['accepted_ns']
             and summary['binding']['generation'] == generation == cancel['result']['stages']['main']['generation']
             and summary['state'] == 'ABORTED' and summary['permit'] is None, 'cancellation belongs to another result')
        need(last['accepted_ns'] < last['terminal_recorded_ns'] <= last['cancel_return_ns'] < last['durable_ns']
             <= last['settled_ns'], 'unexpected broker, receiver or staging order')
        client = [json.loads(line) for line in raw('customer/reads.jsonl').splitlines()]
        endpoint = json.loads(raw('endpoint-events.json'))
        need(len(client) == len(endpoint) == case['reads'], 'read streams differ')
        observed = []
        for index, (reply, event) in enumerate(zip(client, endpoint, strict=True)):
            receipt = reply['receipt']
            begin, end = receipt['begin_ns'], receipt['end_ns']
            if not (last['cancel_return_ns'] < begin <= end < last['settled_ns']):
                continue
            metadata = receipt['metadata']
            obj = reply['object_sha256']
            need(len(obj) == 64 and all(c in '0123456789abcdef' for c in obj), 'unexpected recipient object name')
            content = raw('customer/objects/' + obj)
            request = json.loads(bytes.fromhex(event['request_hex']))['body']
            need(request['generation'] == generation and request['recipient'] == summary['binding']['recipient']
                 and begin <= event['begin_ns'] <= event['end_ns'] <= end
                 and event['metadata'] == metadata
                 and obj == event['served_sha256'] == receipt['download_sha256'] == hashlib.sha256(content).hexdigest()
                 and len(content) == receipt['download_bytes'] == reply['bytes'] == metadata['bytes'],
                 'subscriber, endpoint, or retained payload disagrees')
            observed.append(dict(index=index, begin_ns=begin, end_ns=end, status=metadata['status'],
                                 bytes=len(content), sha256=obj, before_durable=end < last['durable_ns']))
        need([r['index'] for r in observed if r['before_durable']] == case['strictly_after_cancel_before_durable'],
             'narrower window differs from the earlier readback')
        rows.append(dict(case=case['case'], block=case['block'], protection=case['protection'], entry=case['entry'],
                         generation=generation, accepted_ns=last['accepted_ns'], cancel_return_ns=last['cancel_return_ns'],
                         durable_ns=last['durable_ns'], broker_finished_ns=last['settled_ns'],
                         staged_bytes=case['stored_bytes'], reads=observed))
    need(len(rows) == len({r['generation'] for r in rows}) == 8
         and {(r['block'],r['protection'],r['entry']) for r in rows}
         == {(i,p,e) for i in (1,2) for p in ('full','static') for e in ('native','mcp')},
         'incomplete or duplicated cancellation cohort')
    return dict(status='verified', freeze_sha256=FREEZE, original_report_sha256=ORIGINAL_SHA,
                raw_inventory_sha256=previous['inventory_sha256'], verifier_sha256=digest(Path(__file__)), rows=rows,
                scope='The enrolled recipient opened its normal result endpoint after operator cancellation. '
                'Both ends of each selected read precede the accepted staging request\'s recorded finish. '
                'The durable-storage boundary is recorded separately.')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('root', type=Path)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    result = verify(args.root.resolve())
    with args.output.open('x') as stream:
        json.dump(result, stream, indent=2)
        stream.write('\n')
    print(len(result['rows']), 'enrolled generations;', sum(len(r['reads']) for r in result['rows']), 'matched reads')
