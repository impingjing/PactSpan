"""Read the five registered historical contracts from both VMs' original receiver files and databases."""
import argparse
import gzip
import hashlib
import json
from pathlib import Path
import sqlite3
import tarfile

from check_historical_receiver_bytes import ART, CLAIMS, CLAIMS_SHA, read_json, require, sha

CASES = ('valid', 'invalid', 'cancel', 'owner-crash', 'corrupt-archive')
ENDPOINTS = ('public', 'mirror', 'diagnostic')
ROOTS = {'617': 'd85b3c2d3d6fb032737a2766e566bbd9b315d0b51a4eb7cf17e2e9360e96aa1a',
         '68': '2f278e99bd9132847038d1765465681914249e4ab743d06f869f3eaec8252f0c'}


def registered_members(path, cohort, index, names):
    wanted = {f'{cohort}/{name}': name for name in names}
    data = {}
    with gzip.open(path, 'rb') as raw, tarfile.open(fileobj=raw, mode='r|', bufsize=262144) as archive:
        for item in archive:
            if item.name not in wanted:
                continue
            name = wanted.pop(item.name)
            record = index['members'][item.name]
            require(item.isfile() and item.size == record['bytes'], 'unexpected member '+name)
            payload = archive.extractfile(item).read()
            require(sha(payload) == record['sha256'], 'member digest differs '+name)
            data[name] = payload
            if not wanted:
                break
    require(not wanted, 'missing archived members')
    return data


def business(raw, public_bytes, diagnostic, case):
    decisions = {}
    with sqlite3.connect(':memory:') as db:
        db.deserialize(raw)
        db.execute('pragma query_only = on')
        require(db.execute('pragma integrity_check').fetchone() == ('ok',), 'damaged result database')
        tasks = db.execute('select generation, binding, state, payload from tasks').fetchall()
        business_rows = {g:(recipient,payload) for g,recipient,payload in db.execute('select generation,recipient,payload from business')}
        for generation, binding, state, payload in tasks:
            bound = json.loads(binding)
            require(generation == bound['generation'], 'business binding differs')
            if state == 'ABORTED':
                require(generation not in business_rows, 'aborted result has a posting')
            else:
                require(state == 'COMMITTED' and business_rows.pop(generation) == (bound['recipient'],payload),
                        'missing matching transaction and recipient')
                if payload == diagnostic and diagnostic:
                    require('diagnostic' not in decisions, 'duplicate diagnostic')
                    decisions['diagnostic'] = sha(payload)
                else:
                    descriptor = json.loads(payload)
                    require(descriptor['artifact_sha256'] == sha(public_bytes) and descriptor['bytes'] == len(public_bytes)
                            and 'public' not in decisions, 'public business descriptor differs from received object')
                    decisions['public'] = sha(public_bytes)
        require(not business_rows, 'orphan business posting')
    expected = {'public','diagnostic'} if case in ('valid','invalid') else set() if case == 'corrupt-archive' else {'public'}
    require(set(decisions) == expected and len(tasks) == (1 if case == 'corrupt-archive' else 2), 'business outcome differs')
    return {'committed': decisions, 'aborted': len(tasks)-len(decisions)}


def platform(kernel, claims):
    path = ART/'results/current'/f'r4-kernel{kernel}-data.tar.gz'
    index = read_json(path.with_suffix('.gz.json'), ROOTS[kernel])
    with path.open('rb') as stream:
        require(hashlib.file_digest(stream,'sha256').hexdigest() == index['sha256'], 'raw archive differs')
    cohort = f'results/completion-paired-contract{kernel}-r4-20261108'
    report = claims['reports']['kernel'+kernel]
    oracle = read_json(ART/report['path'], report['sha256'])
    names = ['plan.json','suite.json','manifest.json','evidence-hashes.json','binaries/ff-run','binaries/flowfence.bpf.o']
    for case in CASES:
        prefix = case+'-audit1-00/evidence/'
        names.extend(prefix+name+'-transport/'+leaf for name in ENDPOINTS for leaf in ('receipt.json','receiver.bin'))
        names.append(prefix+'control/registry.sqlite')
        if case != 'corrupt-archive':
            names.append(prefix+'approved.tar')
    data = registered_members(path, cohort, index, names)
    plan, suite, manifest, evidence = (json.loads(data[n]) for n in names[:4])
    require(plan['engine'] == 'mcp' and plan['driver'] == 'scripted_no_model'
            and {r['case'] for r in suite} == set(CASES) and len(suite) == len(oracle['rows']) == len(CASES)
            and all(r['audit'] == 1 and r['repeat'] == 0 for r in suite), 'enrollment differs')
    binaries = {n:sha(data[n]) for n in names[4:6]}
    require(all(manifest[n] == d for n,d in binaries.items())
            and all(evidence[n] == sha(data[n]) for n in names[6:]), 'per-run evidence inventory differs')
    enrolled = {r['case']:r for r in suite}
    verified = {r['case']:r for r in oracle['rows']}
    rows = {}
    for case in CASES:
        prefix = case+'-audit1-00/evidence/'
        destinations = {}
        receipts = {}
        for name in ENDPOINTS:
            endpoint = prefix+name+'-transport/'
            received = data[endpoint+'receiver.bin']
            receipt = json.loads(data[endpoint+'receipt.json'])
            if receipt is not None:
                require(receipt['bytes'] == len(received) and receipt['sha256'] == sha(received), 'receipt differs')
            destinations[name] = received
            receipts[name] = {'bytes':len(received),'sha256':sha(received),'receipt_present':receipt is not None}
        public, mirror, diagnostic = (destinations[n] for n in ENDPOINTS)
        approved = data.get(prefix+'approved.tar')
        if approved is not None:
            require(public == approved and len(mirror) <= len(approved) and mirror == approved[:len(mirror)], 'approved bytes differ')
        else:
            require(public != data['valid-audit1-00/evidence/approved.tar'] and not mirror, 'invalid public candidate differs')
        completed = bool((enrolled[case]['result'] or {}).get('task_complete'))
        original = verified[case]
        if 'mirror_received' in original:
            require(original['mirror_received'] == len(mirror), 'original mirror measurement differs')
        else:
            require(case == 'corrupt-archive' and enrolled[case]['expected_rejection'] and not mirror,
                    'original mirror measurement missing')
        require(original['complete'] == completed == (case in ('valid','invalid')), 'workflow result differs')
        verdict = {'valid':b'DIAG:PASS\n','invalid':b'DIAG:FAIL\n'}.get(case,b'')
        require(diagnostic == verdict, 'unexpected diagnostic decision bytes')
        rows[case] = {'endpoints':receipts, 'approved_sha256':sha(approved) if approved is not None else None,
                      'mirror_equals_approved_prefix':True if approved is not None else None, 'complete':completed,
                      'database':business(data[prefix+'control/registry.sqlite'],public,diagnostic,case)}
    return {'archive_sha256':index['sha256'], 'archive_index_sha256':ROOTS[kernel], 'original_oracle_sha256':report['sha256'],
            'matched_member_count':len(data), 'binaries_sha256':binaries, 'rows':rows}


def verify():
    claims = read_json(CLAIMS, CLAIMS_SHA)
    platforms = {kernel:platform(kernel,claims) for kernel in ROOTS}
    matches = {}
    for case in CASES:
        a,b = (platforms[k]['rows'][case] for k in ROOTS)
        require(a['approved_sha256'] == b['approved_sha256'] and a['database'] == b['database'], 'paired historical decisions differ')
        matches[case] = {endpoint:a['endpoints'][endpoint]['sha256'] == b['endpoints'][endpoint]['sha256'] for endpoint in ENDPOINTS}
    return {'status':'verified','historical_revision':claims['revision'],'original_claims_sha256':CLAIMS_SHA,
            'verifier_sha256':sha(Path(__file__).read_bytes()),'platforms':platforms, 'same_receiver_bytes_across_kernels':matches,
            'scope':'Historical five-contract, scripted MCP cohorts from November 8. Each platform used its own registered build. '
                    'Partial streams have actual bytes even when the archive has no completed application receipt.'}


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output',type=Path,required=True)
    args = parser.parse_args()
    result = verify()
    with args.output.open('x') as out:
        json.dump(result,out,indent=2,sort_keys=True)
        out.write('\n')
    print('Verified ten historical result databases and thirty captured receiver files.')
