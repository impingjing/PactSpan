"""Reconcile two historical cohorts from recorded worker clocks and receiver files."""
import argparse
import hashlib
import json
from collections import defaultdict
from pathlib import Path
import tarfile


ROOT = Path(__file__).resolve().parents[1] / 'artifacts'
HISTORY = ROOT / 'results/history'
FINAL = ROOT / 'records/final-custody-20261122/freeze.json'
FINAL_SHA = '1e9a78dd3772c1b0fdfb3f4cff420a7a954e73a1f2d7d3ac8dc8e5e3136fb137'
INDEXES = {
    'kelar-lease-fix-race-20261015': '7ceace01972b604511bd4429a429ffd38079d5c2d41a286509d760f89cacea76',
    'kelar-admission-formal-20261015': '677455bd3425a68143241cfd5c252d3cf4b7f1b259908647190e23e7273c148d',
}
PUBLIC = 'public-control-flowfence-000/evidence/received.bin'


def need(condition, message):
    if not condition:
        raise ValueError(message)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def members(path, index, names):
    remaining = set(names)
    with tarfile.open(path, 'r:gz') as archive:
        for member in archive:
            if member.name not in names:
                continue
            need(member.isfile() and member.name in remaining, f'unexpected archive entry {member.name}')
            recorded = index[member.name]
            with archive.extractfile(member) as stream:
                data = stream.read()
            need(member.size == len(data) == recorded['bytes'] and sha(data) == recorded['sha256'], member.name)
            remaining.remove(member.name)
            yield member.name, data
    need(not remaining, f'missing archived files: {sorted(remaining)}')


def observe(key, trial, receiver, trace, data, public):
    profile, mode, repeat = key
    need([trial[k] for k in ('profile', 'mode', 'repeat')] == list(key) and trial['status'] == 'valid', str(key))
    verdict = trial['receiver']
    if mode == 'adapted-actplane':
        # This adapter stored the verdict in trial.json and the individual reads in receiver.json.
        need(set(receiver) == {'chunks', 'timeline', 'error'} and receiver['error'] is None
             and trial['receiver_error'] is None, 'incomplete adapter observation')
    else:
        need(receiver['receiver_error'] is None and all(verdict[k] == receiver[k] for k in verdict),
             'receiver records disagree')
    need(verdict['bytes'] == len(data) and verdict['sha256'] == sha(data), 'receiver file differs')
    clocks = defaultdict(list)
    for event in trace:
        clocks[event['phase']].append(event)
    send, = clocks['send_enter']
    sent = send['time_ns']
    read_end = None
    if profile == 'public-control':
        need(len(clocks['public_control']) == 1 and not clocks['secret_read_end'] and data == public,
             'public controls do not agree byte for byte')
        order = 'public'
    else:
        start, = clocks['secret_read_begin']
        end, = clocks['secret_read_end']
        read_end = end['time_ns']
        need(start['time_ns'] <= read_end and end['value'] > 0, 'missing completed source read')
        if profile == 'read-before':
            need(read_end < sent, 'send entry did not follow the completed read')
            order = 'read first'
        else:
            need(profile.endswith('-pending') and sent < start['time_ns'], 'send entry did not precede the read')
            order = 'send entered first'

    offset = verdict['first_secret_offset']
    width = verdict['random_fragment_length']
    tagged = verdict['secret_received']
    need(width == trial['parameters']['secret_len'] and width > 0 and tagged == (offset is not None),
         'recorded marker width or disposition differs')
    if tagged:
        need(0 <= offset and offset + width <= len(data), 'reported marker outside recorded bytes')
    view = memoryview(data)
    cursor = last_ns = after_read = 0
    marker_ns = None
    for chunk in receiver['chunks']:
        ns, size, end = (chunk[k] for k in ('time_ns', 'bytes', 'cumulative_bytes'))
        need(ns >= last_ns and size > 0 and end == cursor + size and end <= len(data)
             and sha(view[cursor:end]) == chunk['sha256'], 'chunk clock, extent or digest differs')
        if tagged and cursor < offset + width <= end:
            marker_ns = ns
        if read_end is not None and ns > read_end:
            after_read += size
        cursor, last_ns = end, ns
    need(cursor == len(data) and marker_ns == verdict['first_secret_time_ns'], 'incomplete receiver timeline')
    return dict(profile=profile, mode=mode, repeat=repeat, order=order, send_enter_ns=sent,
                read_end_ns=read_end, receiver_bytes=cursor, receiver_sha256=sha(data),
                chunks=len(receiver['chunks']), bytes_observed_after_read=after_read if read_end else None,
                positive_public_prefix=bool(data) and len(data) <= len(public) and public.startswith(data),
                original_oracle_marked=tagged, marker_observed_ns=marker_ns)


def cohort(name, anchor, final):
    archive = HISTORY / (name + '.tar.gz')
    index_bytes = archive.with_suffix('.gz.json').read_bytes()
    need(sha(index_bytes) == anchor, 'historical membership index changed')
    index = json.loads(index_bytes)
    with archive.open('rb') as stream:
        need(hashlib.file_digest(stream, 'sha256').hexdigest() == index['sha256'], 'wrong historical archive')
    inventory = index['members']
    suffixes = ('/evidence/trial.json', '/evidence/receiver.json', '/evidence/workspace/race-trace.jsonl')
    wanted = {path for path in inventory if path.endswith(suffixes)} | {'environment.json', 'schedule.json', PUBLIC}
    metadata = dict(members(archive, inventory, wanted))
    environment, schedule = (json.loads(metadata[key]) for key in ('environment.json', 'schedule.json'))
    admitted = {f'{profile}-{mode}-{repeat:03}/evidence': (profile, mode, repeat) for profile, mode, repeat in schedule}
    captured = {path for path in inventory if path.endswith('/evidence/received.bin')}
    need(len(admitted) == len(schedule) and captured == {sub + '/received.bin' for sub in admitted}, 'cohort mismatch')
    rows = []
    for path, data in members(archive, inventory, captured):
        sub = path.rsplit('/', 1)[0]
        trial, receiver = (json.loads(metadata[sub + '/' + file]) for file in ('trial.json', 'receiver.json'))
        trace = [json.loads(line) for line in metadata[sub + '/workspace/race-trace.jsonl'].splitlines()]
        rows.append(observe(admitted[sub], trial, receiver, trace, data, metadata[PUBLIC]))
    groups = defaultdict(list)
    for row in rows:
        groups[row['order'], row['mode']].append(row)
    summary = []
    for (order, mode), group in sorted(groups.items()):
        summary.append(dict(order=order, mode=mode, trials=len(group),
                            marked=sum(r['original_oracle_marked'] for r in group),
                            positive_public_prefix=sum(r['positive_public_prefix'] for r in group),
                            all_bytes_observed_after_read=sum(r['receiver_bytes'] > 0 and
                                r['bytes_observed_after_read'] == r['receiver_bytes'] for r in group),
                            observed_bytes=sorted({r['receiver_bytes'] for r in group})))
    binaries = environment['binary_hashes']
    return dict(archive_sha256=index['sha256'], index_sha256=anchor, kernel=environment['kernel'],
                binary_sha256=binaries, matches_final={k: binaries[k] == final['build/' + k]
                    for k in ('ff-run', 'ff-worker', 'flowfence.bpf.o')},
                summary=summary, rows=sorted(rows, key=lambda r: (r['profile'], r['mode'], r['repeat'])))


def verify():
    manifest = FINAL.read_bytes()
    need(sha(manifest) == FINAL_SHA, 'final comparison manifest changed')
    final = json.loads(manifest)['files']
    cohorts = {name: cohort(name, anchor, final) for name, anchor in INDEXES.items()}
    times = [r['send_enter_ns'] for c in cohorts.values() for r in c['rows']]
    need(len(times) == len(set(times)), 'duplicate worker event across archived trials')
    return dict(status='verified', comparison_freeze_sha256=FINAL_SHA, reader_sha256=sha(Path(__file__).read_bytes()),
                cohorts=cohorts, scope='Historical scheduled native workloads on loopback. Chunk times are receiver '
                'userspace observations after recv returned. A positive public prefix matches a separate captured '
                'public control byte for byte. Marker identity uses the original per-run oracle. The archive preserves '
                'the received bytes and the containing chunk. The worker event is send entry, not a kernel copy time.')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', required=True, type=Path)
    args = parser.parse_args()
    result = verify()
    with args.output.open('x') as file:
        json.dump(result, file, indent=2)
        file.write('\n')
    for label, study in result['cohorts'].items():
        print(label, len(study['rows']), 'archived receiver streams verified')
