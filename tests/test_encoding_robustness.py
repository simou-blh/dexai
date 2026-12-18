"""Unit tests for the offline synthetic encoding generator."""
import ast
import re
from pathlib import Path

import pytest

from src.experiments.encoding_robustness import (ENCODINGS, VISIBLE, WORDS, enc_base32, enc_hex,
                                                 enc_words, generate, make_name, to_labels)

DNS_CHARS = re.compile(r"^[A-Za-z0-9._-]+$")
MODULE = Path(__file__).resolve().parents[1] / "src" / "experiments" / "encoding_robustness.py"


@pytest.mark.parametrize("encoding", list(ENCODINGS))
@pytest.mark.parametrize("layout", ["numbered", "plain"])
def test_names_are_cut_valid_and_distinct(encoding, layout):
    names = generate(encoding, layout, 300, seed=7)
    assert all(len(n) <= VISIBLE for n in names)
    assert all(DNS_CHARS.match(n) for n in names)
    assert all(len(lbl) <= 63 for n in names for lbl in n.split("."))
    assert len(set(names)) == len(names)


def test_generation_is_deterministic():
    assert generate("hex", "plain", 50, seed=3) == generate("hex", "plain", 50, seed=3)
    assert generate("hex", "plain", 50, seed=3) != generate("hex", "plain", 50, seed=4)


def test_numbered_layout_starts_with_a_number():
    for n in generate("base32", "numbered", 100, seed=1):
        assert n.split(".")[0].isdigit()
    for n in generate("base32", "plain", 100, seed=1):
        assert not n.split(".")[0].isdigit() or len(n.split(".")[0]) > 5


def test_encoders():
    assert enc_hex(b"\x00\xff") == "00ff"
    assert set(enc_base32(bytes(range(40)))) <= set("abcdefghijklmnopqrstuvwxyz234567")
    w = enc_words(b"\x00")                     # 8 bits -> two 6-bit groups
    assert w == WORDS[0] + WORDS[0]
    assert to_labels("a" * 130) == "a" * 63 + "." + "a" * 63 + "." + "aaaa"


def test_make_name_cut_and_domain():
    assert make_name(b"\x01\x02", enc_hex, chunk=12) == "12.0102.example.com"
    assert len(make_name(bytes(range(40)), enc_hex, chunk=12)) == VISIBLE


def test_module_sends_nothing():
    tree = ast.parse(MODULE.read_text(encoding="utf-8"))
    imported = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imported |= {a.name.split(".")[0] for a in node.names}
        elif isinstance(node, ast.ImportFrom) and node.module:
            imported.add(node.module.split(".")[0])
    assert not imported & {"socket", "subprocess", "requests", "urllib", "http", "dns",
                           "scapy", "os", "asyncio"}
