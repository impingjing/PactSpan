"""Recheck the reports actually consumed by a selected manuscript section."""
import hashlib
import json
import subprocess
import sys
import tempfile
from pathlib import Path

SUPPORT = Path(__file__).resolve().parent
ART = SUPPORT.parent / 'artifacts'
RESULTS = ART / 'results'
CUSTODY = RESULTS / 'final-custody-20261122-retirement'
COST = RESULTS / 'final-custody-20261122-cost'
COST_SUMMARY = COST.with_name(COST.name + '-summary.json')
RELEASE = RESULTS / 'final-approved-release-20261122'
PEER_RELEASE = RESULTS / 'final-approved-release-peer-20261122'
TIMELINE = RESULTS / 'final-recipient-timeline-20261122'

# The remaining readers take the archive adjacent to their -oracle.json.
INPUTS = {
    'protocol/check_public_protocol.py': (),
    'protocol/effects.py': (),
    'protocol/obligations.py': (),
    'protocol/fair_kernel.py': (),
    'experiments/verify_structural_round.py': (RESULTS / 'final-custody-20261122-structural',),
    'verify_effect_retirement.py': (RESULTS / 'final-custody-20261122-effects', '--orchestration',
                                    RESULTS / 'final-custody-20261122-delivery'),
    'verify_cohort_freezes.py': (),
    'verify_model_delivery.py': (RESULTS / 'final-custody-20261122-model-evidence',),
    'check_retirement_policies.py': (),
    'check_parallel_retirement.py': (),
    'check_retirement_cost.py': (COST, COST_SUMMARY),
    'check_return_intervals.py': (COST, COST_SUMMARY),
    'check_model_pairs.py': (),
    'check_model_endpoints.py': (),
    'check_archived_business_relations.py': (),
    'check_label_binding.py': (RESULTS / 'final-label-binding-20261122', RESULTS / 'final-label-binding-peer-20261122'),
    'check_release_kernels.py': (RELEASE, PEER_RELEASE),
    'check_paired_archive_receipts.py': (),
    'check_recipient_observations.py': (),
    'check_service_archive_population.py': (COST,),
    'check_direct_service_receipts.py': (COST, RESULTS / 'final-service-audits-20261122-oracle.json'),
    'check_listener_bindings.py': (),
    'check_deployment_witnesses.py': (),
    'check_recipient_collection.py': (TIMELINE, TIMELINE.with_name(TIMELINE.name + '-oracle.json')),
    'check_open_request_reads.py': (TIMELINE,),
}


def run(reader, *args):
    program = (ART if '/' in reader else SUPPORT) / reader
    proc = subprocess.run([sys.executable, '-B', program, *args], cwd=SUPPORT.parent,
                          stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    if proc.returncode:
        raise RuntimeError(f'{reader} exited {proc.returncode}\n{proc.stdout[-4000:]}')


def check_model_sources(summary):
    version_file = CUSTODY / 'version.json'
    binding_file = CUSTODY / 'freeze-binding.json'
    for name, expected in summary['sources'].items():
        path = ART / name
        if path.parent != CUSTODY or hashlib.sha256(path.read_bytes()).hexdigest() != expected:
            raise ValueError(f'model custody source changed: {name}')
    version = json.loads(version_file.read_bytes())
    binding = json.loads(binding_file.read_bytes())
    manifest_bytes = (ART / summary['freeze']).read_bytes()
    manifest = json.loads(manifest_bytes)
    for path in (version_file, binding_file):
        if str(path.relative_to(ART)) not in summary['sources']:
            raise ValueError(f'custody summary omits {path.name}')
    if (hashlib.sha256(manifest_bytes).hexdigest() != binding['freeze_sha256']
            or binding['freeze_sha256'] != summary['freeze_sha256']
            or binding['version_sha256'] != summary['sources'][str(version_file.relative_to(ART))]
            or version['kernel'] != summary['kernel']):
        raise ValueError('custody kernel or manifest differs from the model summary')
    if (version['manifest_sha256'] != manifest['files'][manifest['bundle']+'/manifest.json']
            or sorted(version['files']) != sorted(binding['matched_executed_files'])
            or any(manifest['files'].get(name) != digest for name, digest in version['files'].items())):
        raise ValueError('custody executable or runtime differs from the freeze')


def same_bytes(rebuilt, expected):
    if rebuilt.read_bytes() != expected.read_bytes():
        raise ValueError(f'raw evidence does not reproduce {expected.relative_to(SUPPORT.parent)}')


def replay(report, reader, work):
    adjacent = report.with_name(report.name.removesuffix('-oracle.json'))
    output = work / 'report.json'
    if reader == 'model summary':
        # The caller joins the model summary to the five independently replayed reports.
        check_model_sources(json.loads(report.read_bytes()))
        return
    if reader == 'export_cost_trials.py':
        # The exporter also compares the full cohort reconstruction to the pinned summary.
        csv = work / 'cost-trials.csv'
        run(reader, COST, csv)
        same_bytes(csv, SUPPORT / 'data' / csv.name)
        return
    if reader == 'validator_cases.py':
        # Its check mode compares against the existing relation report in the archive.
        if not report.is_file():
            raise FileNotFoundError(report)
        run(reader, 'check', report.parent)
        return
    if reader == 'verify_validation_schedule.py':
        csv = work / 'validation-order-trials.csv'
        run(reader, adjacent, '--report', output, '--csv', csv)
        same_bytes(csv, SUPPORT / 'data' / csv.name)
    elif reader == 'static_response_admission.py':
        run(reader, 'check', adjacent, '--report', output)
    else:
        if reader == 'protocol/check_retirement_trace.py':
            inputs = {'custody-trace': ('--custody', CUSTODY), 'cohort-trace': ('--cohort', COST)}[report.stem]
        elif reader == 'check_archive_lineage.py':
            inputs = ('--replay', report)  # fixes the historical subject list for the archive reader
        elif reader == 'check_storage_receipts.py':
            inputs = (report.parent,)
        elif reader == 'check_fixed_release.py' and report.parent == PEER_RELEASE:
            inputs = (PEER_RELEASE / 'raw',)
        elif reader in INPUTS:
            inputs = INPUTS[reader]
        else:
            if not report.name.endswith('-oracle.json') or not adjacent.is_dir():
                raise ValueError(f'missing raw archive for {reader}: {report}')
            inputs = (adjacent,)
        run(reader, *inputs, '--output', output)
    same_bytes(output, report)


def verify(readers, manifest):
    run('scripts/final_freeze.py', 'verify', manifest.parent)
    with tempfile.TemporaryDirectory(prefix='pactspan-paper-evidence-') as tmp:
        for number, (report, (reader, digest)) in enumerate(readers.items(), start=1):
            print(f'[{number}/{len(readers)}] {report.relative_to(RESULTS)}', flush=True)
            work = Path(tmp) / str(number)
            work.mkdir()
            replay(report, reader, work)
            if hashlib.sha256(report.read_bytes()).hexdigest() != digest:
                raise ValueError(f'archived report changed during readback: {report}')
    print(f'Checked {len(readers)} report inputs from the archived runs and model sources.', flush=True)


def record(path, freeze, sections, readers, outputs):
    root = SUPPORT.parent
    programs = {SUPPORT / 'paper_evidence.py', Path(__file__), ART / 'scripts/final_freeze.py'}
    for reader, _ in readers.values():
        if reader != 'model summary':
            programs.add((ART if '/' in reader else SUPPORT) / reader)
    report = {
        'freeze_sha256': freeze, 'sections': list(sections),
        'readers_sha256': {str(p.relative_to(root)): hashlib.sha256(p.read_bytes()).hexdigest() for p in programs},
        'report_inputs': {str(p.relative_to(root)): {'reader': r, 'sha256': d} for p, (r, d) in readers.items()},
        'manuscript_inputs_sha256': {str(p.relative_to(root)): hashlib.sha256(s.encode()).hexdigest()
                                     for p, s in outputs.items()},
    }
    data = (json.dumps(report, indent=2, sort_keys=True) + '\n').encode()
    with tempfile.TemporaryDirectory(dir=path.parent) as directory:
        staged = Path(directory) / 'record.json'
        staged.write_bytes(data)
        try:
            path.hardlink_to(staged)
        except FileExistsError:
            if path.read_bytes() != data:
                raise ValueError(f'existing verification record differs: {path}') from None
