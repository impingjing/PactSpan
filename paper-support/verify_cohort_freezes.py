"""Independently link application and effect experiment snapshots to the common freeze."""
import argparse
import hashlib
import json
from pathlib import Path
from paper_evidence import ART, FREEZE, MANIFEST, checked_json, source_cohort


def sha(path):
    with path.open('rb') as stream:
        return hashlib.file_digest(stream,'sha256').hexdigest()


def verify():
    manifest=checked_json(MANIFEST,FREEZE)
    plan=checked_json(ART/'records/final-lifecycle-plan.json',manifest['files']['records/final-lifecycle-plan.json'])
    report={'freeze_sha256':FREEZE,'cohorts':{}}
    for name in ('structural','effects'):
        evidence=source_cohort(name,name)
        root=ART/'results'/('final-custody-20261122-'+name)
        actual=json.loads((root/'plan.json').read_bytes())
        if name=='structural':
            original=checked_json(ART/plan['structural_plan'],manifest['files'][plan['structural_plan']])
            if actual!=original: raise ValueError('workflow schedule differs from registered plan')
        else:
            registered={(s,e) for s in plan['effect_scenarios'] for e in plan['entries']}
            observed=[(x['scenario'],x['entry']) for x in actual['schedule']]
            if len(observed)!=len(registered) or set(observed)!=registered or actual['renewal']:
                raise ValueError('cooperative schedules differ from registered plan')
        names=('source-manifest.json','binary-manifest.json','runtime-manifest.json','plan.json')
        report['cohorts'][name]={'status':'verified','oracles':evidence,'experiment_hashes':{p:sha(root/p) for p in names}}
    return report


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--output',type=Path,required=True)
    a=p.parse_args()
    result=verify()
    with a.output.open('x') as stream: json.dump(result,stream,indent=2);stream.write('\n')
