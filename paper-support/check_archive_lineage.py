"""Locate archived execution snapshots and compare the retained kernel objects with the paper freeze."""
import argparse
from collections import Counter
import gzip
import hashlib
import json
from pathlib import Path
import subprocess
import tarfile

from check_historical_receiver_bytes import ART, COHORT, INDEX_SHA, read_json, require, sha
from paper_evidence import FREEZE, MANIFEST

RESULTS = ART / 'results'
COMPONENTS = ('build/ff-run', 'build/flowfence.bpf.o', 'services/execution.py',
              'services/protocol_rules.py', 'services/effect_broker.py', 'services/results.py')
MEMBERS = {'build/ff-run': 'binaries/ff-run', 'build/flowfence.bpf.o': 'binaries/flowfence.bpf.o',
           'src/flowfence.bpf.c': 'source/src/flowfence.bpf.c'}
ARCHIVES = {
    '6.8': ('r4-kernel68-data.tar.gz', INDEX_SHA, COHORT),
    '6.17': ('r4-kernel617-data.tar.gz', 'd85b3c2d3d6fb032737a2766e566bbd9b315d0b51a4eb7cf17e2e9360e96aa1a',
             Path('results/completion-paired-contract617-r4-20261108')),
}
MANIFEST_NAMES = ('source-manifest.json', 'binary-manifest.json')


def digest(path):
    with path.open('rb') as stream:
        return hashlib.file_digest(stream, 'sha256').hexdigest()


def section_digests(data):
    # Slice the original bytes. llvm-readelf supplies their boundaries and flags.
    raw = subprocess.run(['llvm-readelf', '--elf-output-style=JSON', '--sections', '-'], input=data,
                         stdout=subprocess.PIPE, check=True)
    elf, = json.loads(raw.stdout)
    require(elf['FileSummary']['Format'] == 'elf64-bpf' and elf['FileSummary']['Arch'] == 'bpfel', 'unexpected ELF')
    sections = [entry['Section'] for entry in elf['Sections']]
    executable = {s['Index'] for s in sections if s['Flags']['Value'] & 4}
    selected = {}
    for s in sections:
        name = s['Name']['Name']
        names = ('.maps', '.symtab', '.strtab', '.BTF', '.BTF.ext', '.rel.BTF', '.rel.BTF.ext', 'license')
        if s['Index'] not in executable and name not in names and not (s['Type']['Name'] == 'SHT_REL' and s['Info'] in executable):
            continue
        offset, size = s['Offset'], s['Size']
        require(offset + size <= len(data) and name not in selected, 'invalid ELF section extent or name')
        selected[name] = {'bytes': size, 'sha256': sha(data[offset:offset+size])}
    return selected


def archived_components(kernel, filename, index_sha, cohort, current_sections, frozen):
    archive = RESULTS / 'current' / filename
    index = read_json(archive.with_name(filename + '.json'), index_sha)
    require(index['status'] == 'full_member_readback_verified' and digest(archive) == index['sha256'], 'archive differs')
    wanted = {str(cohort / member): key for key, member in MEMBERS.items()}
    wanted[str(cohort / 'manifest.json')] = 'manifest'
    blobs = {}
    with gzip.open(archive, 'rb') as compressed, tarfile.open(fileobj=compressed, mode='r|', bufsize=262144) as stream:
        for entry in stream:
            key = wanted.pop(entry.name, None)
            if key is None:
                continue
            expected = index['members'][entry.name]
            require(entry.isfile() and entry.size == expected['bytes'], 'unexpected archive member')
            data = stream.extractfile(entry).read()
            require(sha(data) == expected['sha256'], 'archive member differs')
            blobs[key] = data
            if not wanted:
                break
    require(not wanted, f'missing archived components on {kernel}')
    manifest = json.loads(blobs.pop('manifest'))
    identities = {key: sha(value) for key, value in blobs.items()}
    require(all(manifest[MEMBERS[key]] == value for key, value in identities.items()), 'run manifest differs')
    sections = section_digests(blobs['build/flowfence.bpf.o'])
    return {'archive_sha256': index['sha256'], 'archive_index_sha256': index_sha, 'member_root': str(cohort),
            'components_sha256': identities, 'same_as_freeze': {k: v == frozen[k] for k, v in identities.items()},
            'sections': sections, 'equal_sections': sorted(k for k,v in sections.items() if current_sections.get(k) == v),
            'different_sections': sorted(k for k in sections.keys() | current_sections.keys() if sections.get(k) != current_sections.get(k))}


def snapshot(name, frozen):
    require(name == Path(name).name and name not in ('', '.', '..'), 'invalid cohort name')
    identities, manifests = {}, {}
    for filename in MANIFEST_NAMES:
        path = RESULTS / name / filename
        if path.is_file():
            data = path.read_bytes()
            contents = json.loads(data)
            manifests[filename] = sha(data)
            for key in COMPONENTS:
                if key in contents:
                    require(identities.get(key, contents[key]) == contents[key], 'contradictory component entries')
                    identities[key] = contents[key]
    require(manifests, 'missing snapshots for ' + name)
    missing = sorted(set(COMPONENTS) - identities.keys())
    different = sorted(k for k,v in identities.items() if v != frozen[k])
    status = 'different' if different else ('incomplete' if missing else 'six_match')
    return {'manifests_sha256': manifests, 'components_sha256': identities,
            'different': different, 'missing': missing, 'status': status}


def run(replay):
    frozen = read_json(MANIFEST, FREEZE)['files']
    require(all(digest(ART / k) == frozen[k] for k in set(COMPONENTS) | MEMBERS.keys()), 'local frozen subject differs')
    current = section_digests((ART / 'build/flowfence.bpf.o').read_bytes())
    older = {kernel: archived_components(kernel, *info, current, frozen) for kernel,info in ARCHIVES.items()}
    receiver_file = RESULTS / 'historical-r4-recipient-bytes-readback-20261122.json'
    receivers = read_json(receiver_file, 'dd916065ce8438567e95708ebcd02fc07cfab496aa403d4a5c920bf1012dfbc8')
    require(older['6.8']['components_sha256']['build/flowfence.bpf.o'] == receivers['kernel_program_sha256'] and
            older['6.8']['archive_sha256'] == receivers['files_sha256_relative_to_artifacts'][str(Path('results/current') / ARCHIVES['6.8'][0])],
            'historical receiver observations do not use the compared object')
    # A recorded cohort list keeps replays stable when later experiments are added.
    if replay is None:
        names = sorted({p.parent.name for filename in MANIFEST_NAMES for p in RESULTS.glob('*/' + filename)})
    else:
        names = sorted(json.loads(replay.read_bytes())['snapshots'])
    rows = {name: snapshot(name, frozen) for name in names}
    return {'status': 'verified', 'freeze_sha256': FREEZE, 'verifier_sha256': digest(Path(__file__)),
            'scope': 'Immediate experiment directories with a source or binary manifest. Tests with other provenance formats are outside the census. '
                     'Matching six components identifies candidates for the full freeze check. ELF sections are pre-load bytes. '
                     'Loaded programs, configured maps and end-to-end security outcomes are not inferred across versions.',
            'current_components_sha256': {k:frozen[k] for k in sorted(set(COMPONENTS) | MEMBERS.keys())},
            'current_sections': current, 'archived': older, 'historical_receiver_report_sha256': digest(receiver_file),
            'snapshots': rows, 'snapshot_counts': dict(Counter(r['status'] for r in rows.values()))}


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--replay', type=Path, help='use the cohort names from a previously generated inventory')
    parser.add_argument('--output', required=True, type=Path)
    args = parser.parse_args()
    result = run(args.replay)
    with args.output.open('x') as stream:
        json.dump(result, stream, sort_keys=True, indent=2)
        stream.write('\n')
    print(result['snapshot_counts'])
