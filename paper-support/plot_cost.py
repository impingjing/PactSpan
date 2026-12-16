"""Plot the frozen service-return and native-retirement distributions at print size."""
import csv
from dataclasses import dataclass
from math import ceil, floor, isfinite, log10
from pathlib import Path

import matplotlib.pyplot as plt
from matplotlib.ticker import MaxNLocator

DATA = Path(__file__).resolve().parent / 'data' / 'cost-distributions.csv'
KERNEL_DATA = DATA.with_name('retirement-kernel-distributions.csv')
APPLICATIONS = (('configuration-h00', 'Nginx configuration'), ('reconciliation-h00', 'Ledger reconciliation'))
CONFIGURATIONS = (
    ('host-native', 'Host'),
    ('admission-native', 'Admission only'),
    ('mount-namespace-native', 'Mount namespace'),
    ('full-native-sync', 'Full native, sync'),
    ('full-native-async', 'Full native, async'),
    ('full-mcp-async', 'Full MCP, async'),
    ('compact-native-async', 'Compact, async'),
)
PHASES = (
    ('process_quiescence_ns', 'Process drain'),
    ('network_quiescence_ns', 'Socket drain'),
    ('close_fd_ns', 'FD close'),
    ('unpin_ns', 'Unpin'),
    ('lookup_total_ns', 'ID lookups'),
    ('poll_sleep_ns', 'Poll sleep'),
    ('retirement_ns', 'Exact retirement'),
    ('traced_rcu_wait_union_ns', 'RCU waits (traced)'),
)
WIDTH = 3.36 * 72
HEIGHT = 227
LEFT, RIGHT = 78, WIDTH - 6
TEAL, COPPER = '#14675F', '#A54C2C'
INK, MUTED, GRID = '#182E3C', '#425866', '#D1DBDD'
SERIES = ((TEAL, 'o'), (COPPER, 's'))


@dataclass(frozen=True)
class Distribution:
    n: int
    q1: float
    median: float
    q3: float
    p95: float
    p99: float


def distributions(path):
    """Read percentiles once; the evidence exporter owns sample selection and interpolation."""
    result = {}
    with Path(path).open(newline='') as stream:
        for row in csv.DictReader(stream):
            key = tuple(row[k] for k in ('instance', 'temperature', 'configuration', 'metric'))
            if key in result:
                raise ValueError(f'duplicate distribution: {key}')
            values = [float(row[field]) for field in ('q1', 'median', 'q3', 'p95', 'p99')]
            if not all(map(isfinite, values)) or values != sorted(values):
                raise ValueError(f'invalid quantiles: {key}')
            result[key] = Distribution(int(row['n']), *values)
    return result


def enrolled(data, key):
    sample = data[key]
    if sample.n < 30:
        raise ValueError(f'publication cell has only {sample.n} complete observations: {key}')
    return sample


def text(ax, x, y, value, *, size=7.2, color=INK, weight='normal', ha='left'):
    return ax.text(x, y, value, va='center', ha=ha, fontsize=size, color=color,
                   family='DejaVu Sans', weight=weight, clip_on=False)


def line(ax, x1, x2, y, *, color=GRID, width=.55, z=1):
    ax.plot((x1, x2), (y, y), color=color, linewidth=width, solid_capstyle='butt', zorder=z)


def median_mark(ax, x, y, color, marker):
    ax.plot(x, y, marker=marker, markersize=3.15, markeredgewidth=.75,
            markeredgecolor=color, markerfacecolor='white', zorder=6)


def quantiles(ax, value, y, transform, color, marker):
    q1, med, q3, p95, p99 = (transform(getattr(value, f)) for f in ('q1', 'median', 'q3', 'p95', 'p99'))
    line(ax, q1, p99, y, color=color, width=.75, z=2)
    line(ax, q1, q3, y, color=color, width=2.55, z=3)
    ax.plot([p95, p95], [y-1.35, y+1.35], color=color, lw=.7, zorder=4)
    ax.plot(p99, y, marker='>', markersize=3.1, markeredgewidth=0, markerfacecolor=color, zorder=5)
    median_mark(ax, med, y, color, marker)


def plot(title, cases, row_labels, series_names, scale, ticks, dividers):
    fig = plt.figure(figsize=(WIDTH/72, HEIGHT/72), facecolor='white')
    ax = fig.add_axes([0, 0, 1, 1], xlim=(0, WIDTH), ylim=(HEIGHT, 0))
    ax.set_axis_off()
    text(ax, 1, 6.5, title, size=8.5, weight='bold')
    for x, name, (color, marker) in zip((160, 204), series_names, SERIES):
        median_mark(ax, x, 6.5, color, marker)
        text(ax, x+4.2, 6.5, name, size=7.15, color=color)
    # All glyphs are repeated in both figures. Marker shape also distinguishes
    # the vertically offset series when printed in grayscale.
    median_mark(ax, 4, 19, INK, 'o')
    text(ax, 10, 19, 'Median', size=6.9, color=MUTED)
    line(ax, 57, 72, 19, color=INK, width=2.55)
    text(ax, 76, 19, 'Q1–Q3', size=6.9, color=MUTED)
    ax.plot([130, 130], [17.2, 20.8], color=INK, lw=.75)
    text(ax, 135, 19, 'P95', size=6.9, color=MUTED)
    ax.plot(182, 19, marker='>', markersize=3.8, markeredgewidth=0, markerfacecolor=INK)
    text(ax, 188, 19, 'P99', size=6.9, color=MUTED)
    line(ax, 1, WIDTH-1, 26, color='#A6B7B8')

    row_height = min(11.4, 70 / (len(row_labels) - 1))
    for panel, ((_, application), values) in enumerate(zip(APPLICATIONS, cases)):
        heading = 33 + 91 * panel
        text(ax, 1, heading, application, size=8.0, weight='bold')
        for value, _ in ticks:
            x = scale(value)
            ax.plot([x, x], [heading+6, heading+84], color=GRID, lw=.4, dashes=(1.1, 2.0), zorder=0)
        for row, ((label, pair), name) in enumerate(zip(values, row_labels)):
            y = heading + 12 + row*row_height
            text(ax, 1, y, name, size=7.05, weight='bold' if label=='retirement_ns' else 'normal')
            for delta, sample, (color, marker) in zip((-2.25, 2.25), pair, SERIES):
                quantiles(ax, sample, y+delta, scale, color, marker)
            if row in dividers:
                line(ax, 1, RIGHT, y+row_height/2, color='#D2DBDC', width=.45, z=0)
    line(ax, LEFT, RIGHT, 211.2, color=MUTED)
    for value, name in ticks:
        x = scale(value)
        ax.plot([x, x], [211.2, 213.6], color=MUTED, lw=.55)
        text(ax, x, 219.7, name, size=6.95, color=MUTED, ha='center')
    return fig


def service_return(path=DATA):
    data = distributions(path)
    panels = [[(cfg, [enrolled(data, (app, temp, cfg, 'service_return_ns')) for temp in ('warm', 'cold')])
               for cfg, _ in CONFIGURATIONS] for app, _ in APPLICATIONS]
    upper = max(sample.p99 for panel in panels for _, pair in panel for sample in pair) / 1e9
    ticks = [v for v in MaxNLocator(nbins=5, steps=[1, 2, 2.5, 5, 10]).tick_values(0, upper) if v >= 0]
    scale = lambda ns: LEFT + (RIGHT-LEFT) * ns / (ticks[-1]*1e9)
    return plot('Service return (s)', panels, [label for _, label in CONFIGURATIONS], ('Warm', 'Cold'),
                scale, [(s*1e9, f'{s:g}') for s in ticks], dividers=(2,))


def warm_phases(path=DATA, kernel_path=KERNEL_DATA):
    data = distributions(path)
    data.update(distributions(kernel_path))
    panels = [[(metric, [enrolled(data, (app, 'warm', 'full-native-'+mode, metric)) for mode in ('sync','async')])
               for metric, _ in PHASES] for app, _ in APPLICATIONS]
    lo = min(s.q1 for panel in panels for _, pair in panel for s in pair) / 1e6
    hi = max(s.p99 for panel in panels for _, pair in panel for s in pair) / 1e6
    if lo <= 0:
        raise ValueError('logarithmic duration plot requires positive quartiles')
    start, end = floor(log10(lo)), ceil(log10(hi))
    end = max(end, start+1)
    scale = lambda ns: LEFT + (RIGHT-LEFT) * (log10(ns/1e6)-start)/(end-start)
    ticks = [(1e6*10.0**e, f'{10.0**e:g}' if e<3 else f'{10.0**(e-3):g}k') for e in range(start,end+1)]
    return plot('Warm intervals (ms, log)', panels, [label for _, label in PHASES], ('Sync', 'Async'),
                scale, ticks, dividers=(1, 6))
