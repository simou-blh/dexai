"""The final tables come from the saved results and agree with the published text."""
from pathlib import Path

import pandas as pd

from src.experiments import final_summary as fs

ROOT = Path(__file__).resolve().parents[1]


def test_saved_tables_are_up_to_date(tmp_path, monkeypatch):
    monkeypatch.setattr(fs, "read", lambda n, out=fs.OUT_DIR: pd.read_csv(out / f"{n}.csv", keep_default_na=False, na_values=[""]))
    monkeypatch.setattr(fs, "OUT_DIR", tmp_path)
    fs.main()
    for n in ("final_blind_tests", "final_v3_tools"):
        pd.testing.assert_frame_equal(pd.read_csv(tmp_path / f"{n}.csv"), pd.read_csv(ROOT / "results" / "tables" / f"{n}.csv"))


def test_unscored_dataset_has_no_number():
    b = pd.read_csv(ROOT / "results" / "tables" / "final_blind_tests.csv").set_index("dataset")
    assert b.loc["DNSTunnel2026", ["found", "fpr"]].isna().all() and b.loc["DNSTunnel2026", "blind"] == "not scored"


def test_documents_show_the_same_v3_numbers():
    v = pd.read_csv(ROOT / "results" / "tables" / "final_v3_tools.csv")
    for doc in ("README.md", "docs/FINDINGS.md", "docs/DEXAI_report.md"):
        text = (ROOT / doc).read_text(encoding="utf-8")
        for r in v.itertuples():
            row = next(x for x in text.splitlines() if x.startswith(f"| {r.held_out} ({r.tunnels}) |") and "met" in x + "met")
            assert f"{r.worst_fpr:.2%}" in row and ("missed" in row) == (not r.target_met), (doc, r.held_out)
