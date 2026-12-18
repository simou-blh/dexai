"""Fit the final two-layer detector on all four tools and write its validation reference.

The reference (results/tables/two_layer_final_reference.csv) is what the blind
test must reproduce exactly before it scores anything. Validation benign
captures only; this is not a test result.

Run from the project root, after the outer test:  python -m src.experiments.two_layer_final
"""
import json

import pandas as pd

from src.data.inspect_quality import OUT_DIR
from src.tunnel.final import FinalNames, fit_final_b
from src.tunnel.pipeline import SEEDS, Data

KEYS = ("suffix", "source")


def main():
    choice = json.loads((OUT_DIR / "two_layer_selection.json").read_text(encoding="utf-8"))["final"]
    data, rows = Data(keys=KEYS), []
    for seed in SEEDS:
        fn = FinalNames(data, seed, choice)
        r = fn.reference()
        for key in KEYS:
            _, thr, p = fit_final_b(fn, data, choice, key)
            r[f"alert_threshold_{key}"], r[f"val_windows_{key}"] = repr(thr), len(p)
            r[f"val_alerts_{key}"] = int((p >= thr).sum())
        rows.append(r)
        print(r, flush=True)
    pd.DataFrame(rows).to_csv(OUT_DIR / "two_layer_final_reference.csv", index=False)


if __name__ == "__main__":
    main()
