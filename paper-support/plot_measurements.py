"""Render the single-column manuscript figures from the verified exports (Matplotlib 3.10.8)."""
import argparse
import io
from pathlib import Path

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt

from plot_cost import service_return, warm_phases
from plot_handoff import admission_timeline, service_disposition

FIGURES = Path(__file__).resolve().parents[1] / "latex" / "figures"
plt.rcParams.update({"font.family": "DejaVu Sans", "pdf.fonttype": 42})


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true", help="compare regenerated PDF bytes to the saved figures")
    args = parser.parse_args()
    figures = (("handoff", admission_timeline), ("service-disposition", service_disposition),
               ("latency", service_return), ("warm-phases", warm_phases))
    for name, draw in figures:
        fig = draw()
        output = io.BytesIO()
        fig.savefig(output, format="pdf", metadata={"Title": f"PactSpan {name}", "Creator": "PactSpan figure source",
                                                    "CreationDate": None, "ModDate": None})
        plt.close(fig)
        target = FIGURES / (name + ".pdf")
        if args.check:
            if target.read_bytes() != output.getvalue():
                raise SystemExit(f"figure differs: {target.name}")
        else:
            target.write_bytes(output.getvalue())
        print(target.name)


if __name__ == "__main__":
    main()
