"""Selection of detector v5 (docs/v5_plan.md, section 4): tunnels alerted AND false positives on a network not trained on.

Outer folds: the held-out tool and network are never read; one of the two other
networks trains, the other is measured. Final: two networks train, the third is
measured. Word tunnels are never read here. Outputs: results/tables/v5_inner.csv and
v5_selection.json (commit before the outer test). Finished directions are kept in
data/processed/v5/inner/; with a time limit in seconds the script stops between
directions with exit code 3.

Run from the project root:  python -m src.experiments.v5_select [seconds]
"""
import sys
import time
from itertools import combinations, permutations

import pandas as pd

from src.data.build_v5_tables import folder
from src.data.inspect_quality import OUT_DIR
from src.experiments.v4_select import captures_of
from src.tunnel.pipeline import write_json
from src.v3.pipeline import INNER_SEEDS, NETS, TOOLS, others
from src.v5.core import CONFIGS, label
from src.v5.pipeline import choose, load, measure


def fold_runs(runs, tool, net):
    """Rows that never touched the held-out tool or network."""
    r = runs[(runs["net"] != net) & (runs["train"].isin([n for n in NETS if n != net]))]
    return r[r["out"].str.split("+").map(lambda o: len(o) == 2 and tool in o) & (r["tool"] != tool)]


def main(limit=1e9):
    out = OUT_DIR / "v5_selection.json"
    if out.exists():
        raise SystemExit("the selection already exists; it is made once")
    d, start, longest = folder() / "inner", time.monotonic(), 0.0
    d.mkdir(exist_ok=True)
    data, tunnels = load()
    captures = captures_of(None)
    jobs = [((m,), n, list(combinations(TOOLS, 2))) for m, n in permutations(NETS, 2)]
    jobs += [(others((n,)), n, [(t,) for t in TOOLS]) for n in NETS]
    for train, n, left_out in jobs:
        f, t0 = d / f"{'+'.join(train)}_{n}.csv", time.monotonic()
        if f.exists():
            continue
        if t0 - start + 1.2 * longest > limit:
            raise SystemExit(3)
        pd.DataFrame(measure(data, tunnels, captures, train, n, INNER_SEEDS, left_out)).to_csv(f, index=False)
        longest = max(longest, time.monotonic() - t0)
        print(train, "->", n, f"{time.monotonic() - t0:.0f} s", flush=True)
    runs = pd.concat([pd.read_csv(d / f"{'+'.join(a)}_{n}.csv") for a, n, _ in jobs], ignore_index=True).round(6)
    runs.to_csv(OUT_DIR / "v5_inner.csv", index=False)
    final = runs[~runs["out"].str.contains("+", regex=False)]
    write_json(out, {"inner_seeds": INNER_SEEDS, "configs": [label(c) for c in CONFIGS],
                     "outer": {t: {n: choose(fold_runs(runs, t, n)) for n in NETS} for t in TOOLS}, "final": choose(final)})
    print(out.read_text(encoding="utf-8"))


if __name__ == "__main__":
    main(*map(float, sys.argv[1:2]))
