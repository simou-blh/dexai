"""Detector v3 selection, outer test and summary on a small made-up corpus."""
import numpy as np
import pandas as pd
import pytest

from src.experiments import v3_outer, v3_select, v3_summary
from src.v3 import pipeline as v3

B32 = np.array(list("abcdefghijklmnopqrstuvwxyz234567"))
WORDS = ["mail", "www", "cdn", "static", "img", "api", "login", "news", "shop", "video"]


@pytest.fixture(scope="module")
def corpus(tmp_path_factory):
    """Tunnels with many long random names per window; benign windows with a few words."""
    d, rng = tmp_path_factory.mktemp("v3"), np.random.default_rng(0)
    ids, win, pairs, pool, counts = {}, [], [], [], []

    def nid(s):
        return ids.setdefault(s, len(ids))

    def capture(lab, name, tool, source):
        for key in ("suffix", "source"):
            for variant in ("full",) if tool == "benign" else ("full", "thin10", "thin100"):
                for _ in range(12):
                    if tool == "benign":
                        subs = {f"{rng.choice(WORDS)}{rng.integers(30)}" for _ in range(rng.integers(1, 6))}
                    else:
                        subs = {"".join(rng.choice(B32, 35)) for _ in range(20)}
                    w = len(win)
                    win.append({"window": w, "lab": lab, "capture": name, "tool": tool, "key": key, "variant": variant,
                                "n_queries": len(subs) + 5 * (tool == "benign"), "n_unique": len(subs), "active_s": 50.0})
                    pairs.extend({"window": w, "name_id": nid(s), "n_names": 1} for s in subs)
                    pool.extend({"name_id": nid(s), "source": source, "capture": name, "tool": tool,
                                 **{f"{f}_{n}": tool == "benign" and n == lab for f in ("in", "sfx") for n in v3.NETS}}
                                for s in subs)
                counts.append({"lab": lab, "capture": name, "tool": tool, "key": key, "variant": variant, "windows": 30,
                               "eligible": 24, "sampled": 12, "client_hours": 2})
    for i, t in enumerate(v3.TOOLS):
        capture(("Korving", "Tu")[i % 2], f"{t}/1", t, t)
    for lab, cap, src in (("CIC", "c1", "CIC"), ("UFU", "u1", "UFU"), ("Tu", "ALEXA", "Tu ALEXA"), ("Tu", "d1", "Tu daily")):
        capture(lab, cap, "benign", src)
    for src in ("cesnet", "umbrella"):
        pool += [{"name_id": nid(f"{a}-{b}"), "source": src, "capture": src, "tool": "benign",
                  **{f"{f}_{n}": False for f in ("in", "sfx") for n in v3.NETS}} for a in WORDS for b in WORDS]
    pd.DataFrame({"sub": list(ids)}).to_parquet(d / "names.parquet")
    pd.DataFrame(win).to_parquet(d / "windows.parquet")
    pd.DataFrame(pairs).to_parquet(d / "pairs.parquet")
    pd.DataFrame(pool).drop_duplicates().to_parquet(d / "pool.parquet")
    pd.DataFrame(counts).to_csv(d / "counts.csv", index=False)
    return d


def data(d, **kw):
    return v3.Data(folder=d, counts=d / "counts.csv", **kw)


def test_training_names_never_occur_in_a_network_outside_the_training_set(corpus):
    d = data(corpus)
    p = d.pool.copy()
    p.loc[p["source"] == "cesnet", "in_Tu"] = np.arange((p["source"] == "cesnet").sum()) % 2 == 0
    d.pool = p
    s = v3.NameSet(d, ("CIC", "UFU"), 42)
    assert set(s.benign) == {"CIC", "UFU", "cesnet", "umbrella"}
    assert not set(s.benign["cesnet"]) & set(p.loc[p["in_Tu"] & (p["source"] == "cesnet"), "row"])
    assert set(v3.NameSet(d, ("CIC",), 42, public=False).benign) == {"CIC"}


def test_features_and_layers_agree_with_the_v2_functions(corpus):
    from src.tunnel import layers as la
    d = data(corpus)
    s = v3.NameSet(d, ("CIC",), 42)
    names = pd.read_parquet(corpus / "names.parquet")["sub"].to_numpy(object)
    rows = np.unique(np.concatenate([g.rows for g in d.groups.values()] + [d.pool["row"].to_numpy()]))
    ben = names[np.concatenate(list(s.benign.values()))]
    full = np.hstack([la.static_features(names), la.bigram_features(names, ben)]).astype(np.float32)[:, s.cols]
    assert len(rows) == len(names) and np.allclose(s.X, full, atol=1e-6)
    g = d.groups["iodine"]
    p = np.random.default_rng(1).random(len(g.rows))
    want = [sum(p[g.inv[g.pos == i]]) / (g.count[i] + 5) for i in range(len(g.win))]
    assert np.allclose(g.name_layer(p), want)
    pair = la.window_features(g.win, g.pos, g.n, p[g.inv])[0][:, 3:6]
    assert np.allclose(g.F, pair)


def test_group_weights_balance_classes_tools_and_networks():
    g = np.array(["a", "a", "b", "N", "N", "M"], dtype=object)
    w = v3.group_weights(g, [1, 1, 1, 0, 0, 0], [1, 1, 1, 3, 1, 9])
    assert w[:2].sum() == pytest.approx(w[2]) == pytest.approx(w[3] + w[4]) == pytest.approx(w[5])
    assert w[3] == pytest.approx(3 * w[4]) and w.sum() == pytest.approx(6)


def test_volume_trees_never_fall_when_a_feature_rises(corpus):
    d = data(corpus)
    m = v3.fit_volume(d, v3.TOOLS, v3.NETS, v3.VOLUME_CONFIGS[1], "suffix")
    X = np.random.default_rng(0).random((200, 3)) * 4
    up = X + np.random.default_rng(1).random((200, 3))
    assert (m.predict_proba(up)[:, 1] >= m.predict_proba(X)[:, 1] - 1e-7).all()


def test_choose_takes_worst_tool_then_mean_then_simpler():
    def runs(table):
        return pd.DataFrame([{"name": n, "volume": v, "tool": t, "recall": r} for (n, v), x in table.items() for t, r in x.items()])
    assert v3_select.choose(runs({(0, 0): {"a": 1.0, "b": 0.2}, (2, 1): {"a": 0.5, "b": 0.5}}))["name"] == 2
    assert v3_select.choose(runs({(1, 0): {"a": .9, "b": .5}, (0, 1): {"a": .9001, "b": .5}, (0, 0): {"a": .8, "b": .5}})) \
        == {"name": 0, "volume": 1, "worst_tool_recall": 0.5, "mean_recall": 0.7}


def test_outer_fold_selection_never_uses_its_own_tool_or_network(corpus, monkeypatch):
    monkeypatch.setattr(v3, "CAP_NAMES", 200)
    d = data(corpus)
    vol = {}
    for pair in v3_select.combinations(v3.TOOLS, 2):
        for j, c in enumerate(v3.VOLUME_CONFIGS):
            m = v3.fit_volume(d, v3.without(*pair), ("CIC",), c, "suffix")
            vol[pair, j] = {g: v3.volume_layer(d, m, g) for g in (*pair, "UFU", "Tu")}
    monkeypatch.setattr(v3_select, "NAME_CONFIGS", v3.NAME_CONFIGS[:1])
    r = v3_select.run_block(d, 42, "CIC", vol)
    assert len(r) == 28 * 2 * 2 * 2 and r["recall"].mean() > 0.9
    f = v3_select.fold_runs(r, "det", "Tu")
    assert set(f["cal_net"]) == {"UFU"} and set(f["tool"]) == set(v3.TOOLS) - {"det"} and set(f["also_out"]) == {"det"}
    assert v3_select.fold_runs(r, "det", "CIC").empty


def test_outer_run_and_summary(corpus, monkeypatch, tmp_path):
    monkeypatch.setattr(v3, "CAP_NAMES", 200)
    d = data(corpus, keys=v3_outer.KEYS, variants=v3_outer.VARIANTS)
    choice = {t: {n: {"name": 0, "volume": int(n == "Tu")} for n in v3.NETS} for t in v3.TOOLS}
    frames = v3_outer.run_seed(d, 42, choice, v3_outer.volume_scores(d, choice))
    tunnels, benign, names = frames
    assert len(tunnels) == 8 * 3 * 2 * 7 * 3 and (tunnels["windows"] == 12).all()
    assert set(benign.loc[benign["net"] == "Tu", "capture"]) == {"ALEXA", "d1"} and (benign["scored"] == 12).all()
    assert set(names["mode"]) == {"base", "no_public", "strict"}
    main = tunnels[(tunnels["method"] == "and") & (tunnels["variant"] == "full")]
    assert main["alerted"].mean() > 10
    for n, f in zip(v3_outer.OUTPUTS, frames):
        f.to_csv(tmp_path / f"v3_{n}.csv", index=False)
    pd.read_csv(corpus / "counts.csv").to_csv(tmp_path / "v3_counts.csv", index=False)
    monkeypatch.setattr(v3_summary, "OUT_DIR", tmp_path)
    v3_summary.main()
    s = pd.read_csv(tmp_path / "v3_summary.csv")
    assert len(s) == 8 * 2 * 7 and s["nets"].eq(3).all()


def test_target_needs_every_fold():
    rows = [{"held_out": "x", "key": "suffix", "method": "and", "net": n, "seed": 1, "capture": f"{n}1", "scored": 100,
             "false_alarms": k, "eligible": 1000, "all_windows": 2000, "client_hours": 10} for n, k in (("CIC", 0), ("UFU", 1), ("Tu", 2))]
    tun = pd.DataFrame([{"held_out": "x", "key": "suffix", "method": "and", "net": n, "seed": 1, "variant": "full",
                         "capture": c, "windows": 5, "alerted": 5} for n in v3.NETS for c in ("a", "b")])

    def met(r):
        return v3_summary.per_tool(v3_summary.tunnel_folds(tun).merge(v3_summary.fpr_folds(pd.DataFrame(r)), on=v3_summary.FOLD))
    s = met(rows).iloc[0]
    assert s["worst_fpr"] == pytest.approx(0.02) and not s["target_met"]       # 2.0% is not under 2%
    rows[2]["false_alarms"] = 1
    assert met(rows).iloc[0]["target_met"] and not met(rows[:2] + [{**rows[2], "false_alarms": 90}]).iloc[0]["target_met"]


def test_outer_refuses_to_run_twice(monkeypatch, tmp_path):
    monkeypatch.setattr(v3_outer, "OUT_DIR", tmp_path)
    monkeypatch.setattr(v3_outer, "require_committed", lambda p: None)
    (tmp_path / "v3_names.csv").write_text("x")
    with pytest.raises(SystemExit, match="once"):
        v3_outer.main()
