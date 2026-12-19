"""Loading and scoring shared by the selection, the outer test and the blind test of detector v5."""
import numpy as np
import pandas as pd

from src.data.build_v5_tables import folder
from src.v3.pipeline import TOOLS
from src.v5.core import CONFIGS, Detector, Networks

VERSIONS = ("recorded", "1_per_min", "1_per_10min")
MAX_FPR = 0.01


def load():
    """Benign networks, and the tunnel units of every tool."""
    return Networks(pd.read_parquet(folder() / "benign.parquet")), pd.read_parquet(folder() / "tunnels.parquet")


def versions(tunnels, tools, seed):
    """Recorded tunnels and the replays of one seed."""
    return tunnels[tunnels["tool"].isin(tools) & tunnels["seed"].isin([0, seed])].reset_index(drop=True)


def hits(detector, data, net, x, by):
    """Share and first alert (hours) of every tunnel `by`; it must alert against every site of the network."""
    first = []
    for s in data.sites[net]:
        a = detector(x, data.level[s])
        first.append(x[a].groupby(by)["hours_to_alert"].min())
    return pd.concat(first, axis=1, join="inner").max(axis=1)


def false_alarms(data, net, alert):
    """alert(units, site level, names) on the scored benign units of a network, per site."""
    rows = []
    for s in data.sites[net]:
        x = data.test[s]
        a = np.asarray(alert(x, data.level[s], x["name"]))
        days = x["hour"].nunique() / 24
        rows.append({"site": s, "units": len(x), "false_alarms": int(a.sum()),
                     "pairs_alerted": len(x.loc[a, ["src", "name"]].drop_duplicates()), "days": round(days, 2)})
    return rows


def order(runs):
    """Candidates from best to worst (plan, section 4). runs: config, tool, net, alerted, fpr."""
    per_tool = runs.groupby(["config", "tool"])["alerted"].mean().unstack("tool")
    s = pd.DataFrame({"worst_tool": per_tool.min(axis=1).round(3), "mean": per_tool.mean(axis=1).round(3),
                      "worst_fpr": runs.groupby(["config", "net"])["fpr"].mean().unstack("net").max(axis=1).round(5)}).reset_index()
    ok = s[s["worst_fpr"] < MAX_FPR]
    if ok.empty:
        return s.sort_values(["worst_fpr", "config"])
    return ok.sort_values(["worst_tool", "mean", "worst_fpr", "config"], ascending=[False, False, True, True])


def choose(runs):
    b = order(runs).iloc[0]
    return {"config": int(b["config"]), "worst_tool": float(b["worst_tool"]), "mean": float(b["mean"]),
            "worst_fpr": float(b["worst_fpr"]), "passed": bool(b["worst_fpr"] < MAX_FPR)}


def measure(data, tunnels, captures, train, net, seeds, left_out):
    """Fit every candidate on `train` without each tool of `left_out`, measure recall on it and FPR on `net`."""
    rows = []
    for i, config in enumerate(CONFIGS):
        fitted = {}
        for out in left_out:                                     # out: tools not used for training
            for seed in seeds:
                key = () if config["family"] == "rule" else (out, seed)
                if key not in fitted:
                    d = Detector(data, config, train, versions(tunnels, [t for t in TOOLS if t not in out], seed))
                    f = pd.DataFrame(false_alarms(data, net, d.alerts))
                    fitted[key] = d, f["false_alarms"].sum() / f["units"].sum()
                d, fpr = fitted[key]
                for t in out:
                    x = versions(tunnels, [t], seed)
                    share = [len(hits(d.alerts, data, net, x[x["version"] == v], "capture")) / len(captures[t]) for v in VERSIONS]
                    rows.append({"config": i, "train": "+".join(train), "net": net, "out": "+".join(out), "tool": t, "seed": seed,
                                 **dict(zip(VERSIONS, share)), "alerted": float(np.mean(share)), "fpr": fpr,
                                 "dropped": int((~d.keep).sum())})
    return rows
