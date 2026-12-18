"""Final detector v3 and the DNSTunnel2026 reader and scorer, on made-up records only."""
import numpy as np
import pandas as pd
import pytest

from src.data import build_dnstunnel2026 as bd
from src.experiments import blind_dnstunnel2026 as bt
from src.v3 import pipeline as v3
from src.v3.final import FinalV3
from tests.test_v3_pipeline import B32, WORDS, corpus, data  # noqa: F401 (fixture)


@pytest.fixture(scope="module")
def records(tmp_path_factory):
    d, rng, rows = tmp_path_factory.mktemp("dt"), np.random.default_rng(3), []
    start = pd.Timestamp("2025-02-26 10:00:00")
    for i in range(120):                                                     # fast tunnel, 1 query per second
        rows.append(("".join(rng.choice(B32, 35)) + ".evil.com", start + pd.Timedelta(seconds=i), 1, "uid-a"))
    for i in range(8):                                                       # slow tunnel, never 5 queries a minute
        rows.append(("".join(rng.choice(B32, 35)) + ".slow.net", start + pd.Timedelta(seconds=15 * i + 1), 1, "uid-b"))
    for i in range(600):
        rows.append((f"{rng.choice(WORDS)}{rng.integers(3)}.Good{rng.integers(4)}.org.", start + pd.Timedelta(seconds=float(rng.integers(900))),
                     0, f"uid-{rng.choice(list('abc'))}"))
    rows.append((None, start, 0, "uid-a"))
    f = pd.DataFrame(rows, columns=["FQDN", "Date", "Is Tunnel Data", "Company_uid"]).assign(Response="x")
    f.sample(frac=1, random_state=0).to_csv(d / "raw.csv.gz", index=False)
    bd.events(d / "raw.csv.gz", d, chunksize=100)
    bd.windows(d)
    return d


def test_every_record_is_kept_and_groups_are_not_split(records):
    ev = pd.concat([pd.read_parquet(f).assign(b=f.stem) for f in (records / "events").glob("*.parquet")])
    assert len(ev) == 728 and ev["tunnel"].sum() == 128
    ev["suffix"] = [bd.split_name(q)[1] for q in ev["name"]]
    assert ev.groupby(["company", "suffix"])["b"].nunique().max() == 1
    t = pd.read_parquet(records / "tunnels.parquet").set_index("suffix")
    assert t.loc["evil.com", "queries"] == 120 and t.loc["slow.net", "median_gap"] == 15
    w = pd.concat([pd.read_parquet(f) for f in (records / "windows").glob("*.parquet")])
    assert (w.loc[w["suffix"] == "evil.com", "tunnel_queries"] == 60).all() and "slow.net" not in set(w["suffix"])
    g = ev.assign(w=ev["ts"] // 60).groupby(["company", "suffix", "w"]).size()
    assert len(w) == (g >= 5).sum()


def test_reader_stops_instead_of_guessing(tmp_path):
    with pytest.raises(SystemExit, match="columns"):
        bd.find_columns(["FQDN", "Date"])
    good = {"name": ["a.b.com"], "ts": ["2025-02-26 10:00:01"], "tunnel": ["True"], "company": ["u"]}
    assert bd.clean(pd.DataFrame(good))["tunnel"].tolist() == [True]
    for col, bad in (("tunnel", "maybe"), ("ts", "yesterday-ish")):
        with pytest.raises(SystemExit, match="amend"):
            bd.clean(pd.DataFrame({**good, col: [bad]}))
    pd.DataFrame({"FQDN": ["a.b.com"] * 9, "Date": ["2025-02-26 10:00"] * 9, "Is Tunnel Data": [0] * 9,
                  "Company_uid": ["u"] * 9}).to_csv(tmp_path / "m.csv.gz", index=False)
    with pytest.raises(SystemExit, match="no seconds"):
        bd.events(tmp_path / "m.csv.gz", tmp_path)


def test_final_detector_is_reproducible_and_scores_the_records(corpus, records, monkeypatch):  # noqa: F811
    monkeypatch.setattr(v3, "CAP_NAMES", 200)
    d, choice = data(corpus), {"name": 0, "volume": 1}
    m = FinalV3(d, 42, choice)
    assert m.reference() == FinalV3(d, 42, choice).reference()
    g = d.groups["iodine"]
    names = pd.read_parquet(corpus / "names.parquet")["sub"].tolist()
    s = v3.NameSet(d, v3.NETS, 42)
    assert np.allclose(m.score_names(names), s.score(m.model, np.arange(len(names))))
    assert m.alerts("suffix", g.name_layer(s.score(m.model, g.rows)), g.F, g.count)["and"].mean() > 0.9
    bt.mark_known(records, {"mail1.good1.org"})
    T, B, N = bt.score_seed(m, records)
    a = T[T["rule"] == "and"].set_index("queries")
    assert a.loc[120, "alerted"] == 2 and a.loc[8, ["windows", "alerted"]].tolist() == [0, 0]     # slow one is missed
    w = pd.concat([pd.read_parquet(f) for f in (records / "windows").glob("*.parquet")])
    assert (B.groupby("rule")["windows"].sum() == (w["tunnel_queries"] == 0).sum()).all()
    ev = pd.concat([pd.read_parquet(f) for f in (records / "events").glob("*.parquet")]).drop_duplicates(["company", "name"])
    assert N["names"].sum() == len(ev)
    assert N.loc[N["known"], "names"].sum() == (ev["name"] == "mail1.good1.org").sum() > 0 and "uid" not in T.to_csv() + B.to_csv() + N.to_csv()


def test_blind_summary_counts_a_tunnel_without_windows_as_missed(tmp_path, monkeypatch):
    from src.experiments import blind_dnstunnel2026_summary as bs
    t = pd.DataFrame({"rule": "and", "seed": 1, "tunnel_id": [1, 2, 3, 4], "windows": [5, 5, 5, 0], "alerted": [5, 1, 3, 0],
                      "queries": 9, "names": 9, "median_gap": [0.1, 1.0, 5.0, 15.0]})
    b = pd.DataFrame({"rule": "and", "seed": 1, "company": [1, 2], "windows": [900, 100], "alerted": [9, 10]})
    n = pd.DataFrame({"tunnel": [False, True], "known": False, "names_in": ["empty", "30_or_more"], "names": [3, 4],
                      "flagged": [0, 2], "seed": 1})
    for x, f in (("tunnels", t), ("benign", b), ("names", n)):
        f.to_csv(tmp_path / f"blind_dnstunnel2026_{x}.csv", index=False)
    monkeypatch.setattr(bs, "OUT_DIR", tmp_path)
    bs.main()
    s = pd.read_csv(tmp_path / "blind_dnstunnel2026_summary.csv").set_index("part")
    assert s.loc["all", "tunnels_alerted"] == 0.75 and s.loc["all", "fpr"] == pytest.approx(0.019)
    assert s.loc["gap_over_12s", "tunnels_alerted"] == 0 and not s["target_met"].any()
