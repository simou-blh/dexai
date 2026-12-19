"""Selection of detector v6 (docs/v6_plan.md, section 4). Commit its outputs before the outer test.

Reads the adversarial tunnels of the development seed only. Writes results/tables/v6_inner.csv
(every rule in every network) and v6_selection.json: "final" from the four networks, "outer"
from each group of three.

Run from the project root:  python -m src.v6.select
"""
import pandas as pd

from src.data.build_v6_tables import folder
from src.data.inspect_quality import OUT_DIR
from src.tunnel.pipeline import write_json
from src.v3.pipeline import INNER_SEEDS
from src.v6.adversary import DEV_SEED, PER_CELL, KINDS, GAPS
from src.v6.core import NO_PERSISTENCE, RULES, Networks, label

NETS, MARGIN = ("CIC", "UFU", "Tu", "GraphTunnel"), 0.005
ALL_RULES = [*RULES, *NO_PERSISTENCE]
N_TUNNELS = PER_CELL * len(KINDS) * len(GAPS)


def tool_share(caught, meta):
    """Share of tunnels alerted, mean of the tools. meta: one row per tunnel, with id and tool."""
    return float(meta["id"].isin(caught.index).groupby(meta["tool"]).mean().mean())


def measure(data, adversarial, tools, nets):
    """Every rule in every network of `nets`, the whitelist coming from the others of `nets`."""
    rows, meta = [], tools[["id", "tool"]].drop_duplicates("id")
    for i, rule in enumerate(ALL_RULES):
        for n in nets:
            f = pd.DataFrame(data.false_alarms(n, rule, data.whitelist([x for x in nets if x != n])))
            rows.append({"rule": i, "label": label(rule), "nets": "+".join(nets), "net": n, "units": int(f["units"].sum()),
                         "false_alarms": int(f["false_alarms"].sum()), "fpr": f["false_alarms"].sum() / f["units"].sum(),
                         "adversarial": len(data.caught(n, adversarial, rule)) / N_TUNNELS, "tools": tool_share(data.caught(n, tools, rule), meta)})
    return rows


def choose(runs, dropped=()):
    """Best rule with persistence, in the order of the plan."""
    ok = [i for i, r in enumerate(RULES) if not set(r["stats"]) & set(dropped)]
    s = runs[runs["rule"].isin(ok)].groupby("rule").agg(worst_fpr=("fpr", "max"), adversarial=("adversarial", "min"), tools=("tools", "min")).round(5).reset_index()
    good = s[s["worst_fpr"] < MARGIN]
    if good.empty:
        b = s.sort_values(["worst_fpr", "rule"]).iloc[0]
    else:
        good = good.assign(size=[len(RULES[int(i)]["stats"]) for i in good["rule"]])
        b = good.sort_values(["adversarial", "tools", "worst_fpr", "size", "rule"], ascending=[False, False, True, True, True]).iloc[0]
    i = int(b["rule"])
    return {"rule": i, "label": label(RULES[i]), "worst_fpr": float(b["worst_fpr"]), "adversarial_worst_net": float(b["adversarial"]),
            "tools_worst_net": float(b["tools"]), "passed": bool(b["worst_fpr"] < MARGIN)}


def main():
    out = OUT_DIR / "v6_selection.json"
    if out.exists():
        raise SystemExit("the selection already exists; it is made once")
    data = Networks(pd.read_parquet(folder() / "benign.parquet"))
    adversarial, tools = pd.read_parquet(folder() / f"adversary_{DEV_SEED}.parquet"), pd.read_parquet(folder() / "tools.parquet")
    tools = tools[tools["seed"].isin(INNER_SEEDS)].reset_index(drop=True)
    groups = {"final": NETS, **{o: tuple(n for n in NETS if n != o) for o in NETS}}
    runs, chosen, dropped = [], {}, {}
    for g, nets in groups.items():
        r = pd.DataFrame(measure(data, adversarial, tools, nets))
        dropped[g] = sorted(data.dropped(nets))
        chosen[g] = choose(r, dropped[g])
        runs.append(r)
        print(g, chosen[g], "dropped:", dropped[g], flush=True)
    pd.concat(runs, ignore_index=True).round(6).to_csv(OUT_DIR / "v6_inner.csv", index=False)
    final = chosen.pop("final")
    write_json(out, {"margin": MARGIN, "final": final, "outer": chosen, "dropped": dropped,
                     "rho": {s: {c: round(v, 3) for c, v in x.items()} for s, x in data.rho.items()},
                     "limits": {s: {c: round(v, 3) for c, v in x.items()} for s, x in data.level.items()}})


if __name__ == "__main__":
    main()
