"""Bubnov blind-test scripts on hand-made data (no download)."""
import numpy as np
import pandas as pd
import pytest

from src.data.download_bubnov import verify
from src.experiments.blind_bubnov import clean, frozen_ids, read_classes, report


def test_changed_file_stops_the_test():
    with pytest.raises(SystemExit):
        verify("dtqbc-m-val.csv", b"tampered")


def test_only_label_and_name_are_read():
    a = b"label,qname,qdcount\n0,Google.com.,1\n4,x1.t.example.com.,1\n"
    b = "label,qname,qdcount\n3,0a\ufffdb.c.com.,7\n".encode()
    t = read_classes([a, b])
    assert t["name"].tolist() == ["google.com", "x1.t.example.com", "0a\ufffdb.c.com"]
    assert t["cls"].tolist() == [0, 4, 3] and t.shape[1] == 2


@pytest.mark.parametrize("blob", [b"qname,label\na.com,0\n", b"label,qname\n9,a.com.\n", b"label,qname\n0,a,b\n"])
def test_unexpected_layout_stops(blob):
    with pytest.raises(SystemExit):
        read_classes([blob])


def test_cleaning_counts_every_dropped_name():
    t = pd.DataFrame({"name": ["a.com", "a.com", "b.com", "b.com", "q.c.com", "k.com"], "cls": [0, 0, 0, 4, 4, 0]})
    out, c = clean(t, {"k.com"})
    assert out["name"].tolist() == ["a.com", "q.c.com"] and out["sub"].tolist() == ["", "q"]
    assert c.loc[0, ["rows", "distinct", "dropped_ambiguous", "dropped_in_training_data", "scored",
                     "scored_non_empty"]].tolist() == [4, 3, 1, 1, 1, 0]
    assert c.loc[4, "scored"] == 1


def test_report_has_every_class_and_length_bin():
    t = pd.DataFrame({"cls": [0, 4, 4], "sub": ["", "abc", "x" * 41]})
    rows, bins = report(t, np.array([0.0, 0.2, 0.9]), 42, "m", tau=0.9)
    tuns = next(r for r in rows if r["class"] == "tuns" and r["names_in"] == "all")
    assert (tuns["n"], tuns["flagged"], tuns["blind"]) == (2, 1, True) and tuns["review"] == 0.5
    assert len(bins) == 15 and sum(b["n"] for b in bins) == 3


def test_scoring_needs_frozen_blob_ids():
    with pytest.raises(SystemExit):
        frozen_ids("## 7. Frozen blob ids\nTo be added.")
    assert frozen_ids("## 7. x\n| `src/a.py` | `" + "a" * 40 + "` |\n") == {"src/a.py": "a" * 40}
