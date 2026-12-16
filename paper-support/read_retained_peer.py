"""Inventory the second VM's PactSpan study records and hash the two retained endpoints' evidence."""
import argparse
import hashlib
import json
from pathlib import Path
import platform


def digest(path):
    with path.open('rb') as stream:
        return hashlib.file_digest(stream,'sha256').hexdigest()


def inventory(home, release, database):
    manifest = release/'subject/artifacts/records/final-custody-20261122/freeze.json'
    freeze = digest(manifest)
    components = json.loads(manifest.read_bytes())['files']
    names = ('build/ff-run','build/flowfence.bpf.o','services/execution.py','services/protocol_rules.py',
             'services/effect_broker.py','services/results.py')
    roots = {}
    for project in sorted(home.iterdir()):
        if not project.name.lower().startswith(('flowfence','pactspan')) or not project.is_dir():
            continue
        results = next((d for d in (project/'artifacts/results',project/'results') if d.is_dir()),None)
        if results is None:
            roots[project.name] = {'result_directory': None}
            continue
        entries = sorted(results.iterdir())
        checked, matches = [], []
        for entry in entries:
            identity = {}
            probes = [entry] if entry.is_file() and entry.suffix == '.json' else []
            if entry.is_dir():
                probes = [entry/n for n in ('registration.json','plan.json','source-manifest.json','binary-manifest.json')
                          if (entry/n).is_file()]
            for probe in probes:
                raw = probe.read_bytes()
                checked.append(str(probe.relative_to(results)))
                if freeze.encode('ascii') in raw:
                    matches.append(str(probe.relative_to(results)))
                if probe.name in ('source-manifest.json','binary-manifest.json'):
                    identities = json.loads(raw)
                    identity.update({k:identities[k] for k in names if k in identities})
            if all(identity.get(k) == components[k] for k in names):
                matches.append(entry.name+'/[six component digests]')
        roots[project.name] = {'result_directory':str(results.relative_to(home)), 'entries':[p.name for p in entries],
                               'inspected_metadata':checked, 'matching_final_identity':matches}
    return {'kernel':platform.release(), 'freeze_sha256':freeze, 'home_projects':roots,
            'release_workspace':str(release), 'store_database':str(database),
            'release_plan_sha256':digest(release/'raw/plan.json'),
            'release_inventory_sha256':digest(release/'raw/evidence-hashes.json'), 'database_sha256':digest(database),
            'scope':'Named project directories under the designated account, immediate results entries, and the two '
                    'retained locations from earlier runs. An inventory does not establish outcomes absent from the records.'}


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('project_home',type=Path)
    parser.add_argument('release_workspace',type=Path)
    parser.add_argument('store_database',type=Path)
    args = parser.parse_args()
    print(json.dumps(inventory(args.project_home,args.release_workspace,args.store_database),indent=2,sort_keys=True))
