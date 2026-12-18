"""Fit detector v3 on all tools and networks and write its reference (not a test result).

A blind test must reproduce results/tables/v3_final_reference.csv exactly before
it scores anything. Run after the outer test:  python -m src.experiments.v3_final
"""
import gc
import json

import pandas as pd

from src.data.inspect_quality import OUT_DIR
from src.v3.final import FinalV3
from src.v3.pipeline import SEEDS, Data


def main():
    choice = json.loads((OUT_DIR / "v3_selection.json").read_text(encoding="utf-8"))["final"]
    data, rows = Data(), []
    for seed in SEEDS:
        rows.append(FinalV3(data, seed, choice).reference())
        print(rows[-1], flush=True)
        gc.collect()
    pd.DataFrame(rows).to_csv(OUT_DIR / "v3_final_reference.csv", index=False)


if __name__ == "__main__":
    main()
