"""Compare corresponding receiver files and consumer downloads from two independent kernels."""
import argparse
import json
from pathlib import Path

from check_fixed_release import ART, FREEZE, SUPPORT, digest, need, read, verify


def compare(primary, peer):
    primary = primary.resolve()
    peer = peer.resolve()
    secondary = peer / 'raw'
    first, second = verify(primary), verify(secondary)
    env, outside, inside = (read(peer / n) for n in ('registration.json', 'host-before.json', 'inside.json'))
    ssh = read(peer / 'peer.json')
    local = env['local']
    need(first['plan_sha256'] == second['plan_sha256'] and first['driver_sha256'] == second['driver_sha256']
         == env['workload_driver_sha256'] and first['freeze_sha256'] == second['freeze_sha256'] == env['freeze_sha256'] == FREEZE
         and read(peer / 'oracle.json') == second and env['peer_driver_sha256'] == digest(SUPPORT / 'release_peer.py'),
         'kernel runs have different enrollment or execution subjects')
    freeze = read(ART / 'records/final-custody-20261122/freeze.json')
    deps = read(ART / freeze['bundle'] / 'manifest.json')['host_reads']
    need(read(primary / 'registration.json')['kernel'] == local['kernel'] and read(secondary / 'registration.json')['kernel']
         == inside['kernel'] == outside['kernel'] == ssh['kernel'] and local['kernel'] != inside['kernel']
         and local['boot'] != inside['boot'] == outside['boot'] and ssh['host_key'].startswith('SHA256:')
         and not local['differing_host_reads'] and local['host_reads'] == inside['host_reads'] == deps
         and outside == read(peer / 'host-after.json') and outside['mount_namespace'] != inside['mount_namespace']
         and sorted(n for n in deps if outside['host_reads'][n] != deps[n]) == outside['differing_host_reads']
         and outside['differing_host_reads'] in ([], ['/etc/ld.so.cache'])
         and not inside['differing_host_reads'] and 'ro' in inside['cache_mount_options'],
         'boot identities, peer library hashes or namespace views differ')
    log = (peer / 'run.log').read_text().splitlines()
    need(log.count(FREEZE) == 2 and log[0] == log[-1] == FREEZE, 'peer workload did not recheck its freeze before and after')
    plan = read(primary / 'plan.json')
    by_kernel = [set(), set()]
    matched_receivers, matched_downloads, posted = [], 0, 0
    for policy, entry in plan['schedule']:
        case = f'{policy}-{entry}'
        for name in ['public', *plan['samples']]:
            left, right = (base / case / name for base in (primary, secondary))
            generation = []
            for keys, stage in zip(by_kernel, (left, right), strict=True):
                g = read(stage / 'public/binding.json')['generation']
                keys.add(g)
                generation.append(g)
            obj = (left / 'transport/receiver.bin').read_bytes()
            for f in ['transport/receiver.bin', 'received/object.bin', 'before.tar', 'after.tar']:
                need((right / f).read_bytes() == (left / f).read_bytes() == obj,
                     'kernel-specific artifact content: ' + case + '/' + name + '/' + f)
            matched_downloads += 2
            if name == 'public':
                need((left / 'after-branches.tar').read_bytes() == (right / 'after-branches.tar').read_bytes() == obj
                     and read(left / 'posting-before.json')['result']['business_rows']
                         == read(right / 'posting-before.json')['result']['business_rows'], 'ledger readback or posting differs')
                matched_downloads += 1
                posted += 1
            matched_receivers.append({'protection': policy, 'public_entry': entry, 'stage': name, 'generations': generation,
                                      'receiver_sha256': digest(left / 'transport/receiver.bin'), 'bytes': len(obj)})
    need(not by_kernel[0].intersection(by_kernel[1]) and len(by_kernel[0]) == len(by_kernel[1]) == len(matched_receivers)
         and matched_downloads == first['consumer_downloads'] == second['consumer_downloads']
         and first['differing_offsets_zero_based'] == second['differing_offsets_zero_based'],
         'duplicate execution identity, missing consumer match or different release field')
    return {'status': 'verified', 'freeze_sha256': FREEZE, 'verifier_sha256': digest(Path(__file__)),
            'workload_verifier_sha256': first['verifier_sha256'], 'workload_driver_sha256': first['driver_sha256'],
            'peer_driver_sha256': env['peer_driver_sha256'], 'peer_report_sha256': digest(peer / 'oracle.json'),
            'kernels': [local['kernel'], inside['kernel']], 'boot_ids': [local['boot'], inside['boot']],
            'inputs_sha256': [first['inventory_sha256'], second['inventory_sha256']], 'plan_sha256': first['plan_sha256'],
            'environment_evidence': {n: digest(peer / n) for n in ('registration.json', 'peer.json', 'host-before.json',
                                                                    'inside.json', 'host-after.json', 'run.log')},
            'verified_host_dependencies': len(deps), 'namespace_overrides': outside['differing_host_reads'],
            'matching_ledger_postings': posted, 'matching_consumer_downloads': matched_downloads, 'rows': matched_receivers,
            'scope': 'Same synthetic contract layout and bytes on two kernel boots on one server. Each cell is a functional '
                     'comparison. The workloads were executed sequentially, without enrolling cross-kernel performance.'}


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('primary', type=Path)
    parser.add_argument('peer', type=Path)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    result = compare(args.primary, args.peer)
    with args.output.open('x') as stream:
        json.dump(result, stream, sort_keys=True, indent=2)
        stream.write('\n')
    print(*result['kernels'], len(result['rows']), 'matched stage objects')
