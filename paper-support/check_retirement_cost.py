"""Recompute CPU, nested wait intervals, and return/UID ordering from per-run records."""
import argparse
from collections import defaultdict
import hashlib
import json
from pathlib import Path
from statistics import median, quantiles

FREEZE='1e9a78dd3772c1b0fdfb3f4cff420a7a954e73a1f2d7d3ac8dc8e5e3136fb137'


def read(p):
    return json.loads(p.read_bytes())


def distribution(values):
    return {'n':len(values),'median':median(values),
            **dict(zip(('q1','q3','p95','p99'),[quantiles(values,n=100,method='inclusive')[i] for i in (24,74,94,98)]))}


def verify(root, official):
    counts=read(official)
    assert read(root/'version.json')['freeze_sha256']==counts['freeze_sha256']==FREEZE and counts['trials']==840
    excluded=read(Path(__file__).resolve().parent/'data/measurement-context.json')['identified_interval']['possibly_overlapping_trials_with_one_second_margin']
    data=defaultdict(lambda:defaultdict(list))
    wall=defaultdict(list)
    for i in range(1,counts['trials']+1):
        path=root/f'{i:04d}'
        raw=read(path/'outcome.json')
        if raw['status']!='completed':
            continue
        key='/'.join(raw[k] for k in ('instance','temperature','configuration'))
        wall[key].append((i,raw['end_ns']-raw['begin_ns']))
        p=path/'retirement-profile.json'
        if not p.exists():
            continue
        profile=read(p)
        interval=raw['metrics']['retirement_ns']
        retired=raw['begin_ns']+raw['metrics']['retired_from_start_ns']
        commit=raw['begin_ns']+raw['metrics']['commit_from_start_ns']
        assert profile['fd_close_begin_ns']<=profile['fd_close_end_ns']<=profile['unpin_end_ns']<=profile['absent_probe_ns']<=retired
        assert profile['retire_cpu_ns']>=0 and profile['poll_sleep_wall_ns']>=0
        for label,v in [('cpu_ns',profile['retire_cpu_ns']),('sleep_ns',profile['poll_sleep_wall_ns']),
                        ('program_query_ns',profile['probe_cpu_wall_ns']),('retire_ns',interval),
                        ('commit_to_retirement_ns',retired-commit),('retirement_after_return',int(retired>raw['end_ns'])),
                        ('retirement_after_commit',int(retired>commit))]:
            data[key][label].append(v)
    result={}
    for key,group in data.items():
        assert len(group['retire_ns'])==counts['cells'][key]['completed']
        estimated=counts['cells'][key]['statistics']['retirement_ns']['median']
        assert median(group['retire_ns'])==estimated
        result[key]={label:sum(values) if label.startswith('retirement_after_') else distribution(values) for label,values in group.items()}
    sensitivity={}
    for cell,items in wall.items():
        remaining=[v for i,v in items if i not in excluded]
        if len(remaining)!=len(items):
            sensitivity[cell]={'all':distribution([v for _,v in items]),'without_overlap':distribution(remaining)}
    return {'status':'verified','freeze_sha256':FREEZE,'input_inventory_sha256':hashlib.sha256((root/'evidence-hashes.json').read_bytes()).hexdigest(),
            'summary_sha256':hashlib.sha256(official.read_bytes()).hexdigest(),'cells':result,'sensitivity':sensitivity}


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('run',type=Path);p.add_argument('summary',type=Path);p.add_argument('--output',type=Path,required=True)
    a=p.parse_args();result=verify(a.run,a.summary)
    with a.output.open('x') as f: json.dump(result,f,indent=2);f.write('\n')
    print(len(result['cells']),'managed cells')
