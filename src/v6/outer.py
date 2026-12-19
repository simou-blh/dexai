"""Outer test of detector v6: one network held out (docs/v6_plan.md, section 6). Development, not blind.

Runs ONCE, with v6_selection.json committed and unchanged. Raw outputs in results/tables/:
v6_benign.csv, v6_adversary.csv (seed 2030), v6_tools.csv (recorded, and replays of seeds 45 and 46).
Methods: v6, the same rule without persistence, the same rule without whitelist, v5.

Run from the project root:  python -m src.v6.outer
"""
import json

import pandas as pd

from src.data.build_v6_tables import folder
from src.data.inspect_quality import OUT_DIR
from src.experiments.two_layer_outer import require_committed
from src.v6.adversary import CELL, OUTER_SEED
from src.v6.core import RULES, V5_RULE, Networks
from src.v6.select import NETS

OUTPUTS, REPLAY_SEEDS = ("benign", "adversary", "tools"), (45, 46)


def methods(rule, whitelist):
    return {"v6": (rule, whitelist), "v6_no_persistence": ({**rule, "k": 1, "n": 1}, whitelist),
            "v6_no_whitelist": (rule, frozenset()), "v5": (V5_RULE, whitelist)}


def shares(caught, x, by):
    meta = x[["id", *by]].drop_duplicates("id")
    meta = meta.assign(first=meta["id"].map(caught))
    return meta.groupby(by).agg(tunnels=("id", "size"), alerted=("first", "count"), median_hours=("first", "median")).reset_index()


def main():
    selection = OUT_DIR / "v6_selection.json"
    require_committed(selection)
    paths = {n: OUT_DIR / f"v6_{n}.csv" for n in OUTPUTS}
    if any(p.exists() for p in paths.values()):
        raise SystemExit("the outer test has already been run; it is run once")
    outer = json.loads(selection.read_text(encoding="utf-8"))["outer"]
    data = Networks(pd.read_parquet(folder() / "benign.parquet"))
    adversarial, tools = pd.read_parquet(folder() / f"adversary_{OUTER_SEED}.parquet"), pd.read_parquet(folder() / "tools.parquet")
    tools = tools[tools["seed"].isin((0, *REPLAY_SEEDS))].reset_index(drop=True)
    rows = {n: [] for n in OUTPUTS}
    for net in NETS:
        for m, (rule, white) in methods(RULES[outer[net]["rule"]], data.whitelist([n for n in NETS if n != net])).items():
            tag = {"net": net, "method": m}
            rows["benign"].append(pd.DataFrame(data.false_alarms(net, rule, white)).assign(**tag))
            rows["adversary"].append(shares(data.caught(net, adversarial, rule), adversarial, CELL).assign(**tag))
            rows["tools"].append(shares(data.caught(net, tools, rule), tools, ["tool", "version"]).assign(**tag))
    for n, p in paths.items():
        pd.concat(rows[n], ignore_index=True).to_csv(p, index=False)
        print("written", p.name)


if __name__ == "__main__":
    main()
