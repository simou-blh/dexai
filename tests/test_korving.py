"""Blind-test pipeline for Korving-F, on hand-made fixtures (no real data)."""
import ast
import io
import json
import tarfile
from collections import Counter
from pathlib import Path

import dpkt
import pandas as pd
import pytest

from src.data import build_korving_table as bk
from src.data.download_korving import wanted
from src.experiments import blind_korving as bl

ROOT = Path(__file__).resolve().parents[1]


def metadata(tool="iodine", server="PowerDNS", variables=None):
    variables = {"encoding": "base32", "passphrase": "x", "record_type": "txt"} if variables is None else variables
    comps = [{"name": server, "run": {"val": "dns server"}},
             {"name": f"{tool}_server"},
             {"name": f"{tool}_client", "run": {"val": f"{tool} -z example.attack 192.168.0.10"}}]
    return ("execution_time: 2022-04-01 17:17:04\n\n"
            f"variables: {json.dumps(variables)}\n\n"
            f"scenario: {json.dumps({'name': 's', 'components': comps})}\n")


def dns_query(name, qr=0):
    flags = 0x8180 if qr else 0x0100
    q = b"".join(bytes([len(p)]) + p for p in name.split(b".")) + b"\x00" + b"\x00\x10\x00\x01"
    return (b"\x12\x34" + flags.to_bytes(2, "big") + b"\x00\x01" + b"\x00" * 6) + q


def packet(payload, proto="udp", dport=53, sport=40000):
    if proto == "udp":
        seg = dpkt.udp.UDP(sport=sport, dport=dport, data=payload)
        seg.ulen = len(seg)
        p = 17
    else:
        seg = dpkt.tcp.TCP(sport=sport, dport=dport, flags=0x18,
                           data=len(payload).to_bytes(2, "big") + payload)
        p = 6
    ip = dpkt.ip.IP(src=b"\xc0\xa8\x00\x1e", dst=b"\xc0\xa8\x00\x0a", p=p, data=seg)
    ip.len = len(ip)
    return bytes(dpkt.ethernet.Ethernet(src=b"\x00" * 6, dst=b"\x00" * 6, type=0x0800, data=ip))


def pcap_bytes(packets):
    buf = io.BytesIO()
    w = dpkt.pcap.Writer(buf, linktype=1)
    for i, pk in enumerate(packets):
        w.writepkt(pk, ts=1.0 + i)
    return buf.getvalue()


def make_scenario(tmp_path, log_text, extra_members=()):
    sid = "abc123"
    folder = tmp_path / "dns_tunnel_file_transfer" / sid
    folder.mkdir(parents=True)
    (folder / ".metadata").write_text(metadata(), encoding="utf-8")
    pk = [packet(dns_query(b"aaaa.example.attack")),                 # tunnel, UDP
          packet(dns_query(b"aaaa.example.attack")),                 # same name again
          packet(dns_query(b"bbbb.example.attack"), proto="tcp"),    # tunnel, TCP
          packet(dns_query(b"aaaa.example.attack", qr=1), dport=40000, sport=53),  # answer
          packet(dns_query(b"ubuntu.com")),                          # background
          packet(dns_query(b"c\xe9d.example.attack"))]               # non-ASCII byte
    with tarfile.open(folder / f"{sid}_full_dataset.tar.gz", "w:gz") as tar:
        for nm, data in [("tmp/dns.pcap", pcap_bytes(pk)), ("tmp/pdns.log", log_text.encode()),
                         *extra_members]:
            info = tarfile.TarInfo(nm)
            info.size = len(data)
            tar.addfile(info, io.BytesIO(data))
    return folder


def test_parse_metadata_tool_server_encoding():
    m = bk.parse_metadata(metadata())
    assert m == {"tool": "iodine", "encoding": "base32", "record_type": "txt", "compression": "-",
                 "server": "POWERDNS", "domain": "example.attack"}
    d = bk.parse_metadata(metadata("dns2tcp", "BIND9", {"compression": "-c", "record_type": "KEY"}))
    assert (d["tool"], d["encoding"], d["compression"], d["server"]) == ("dns2tcp", "dns2tcp", "compressed", "BIND9")
    c = bk.parse_metadata(metadata("dnscat", "COREDNS", {}))
    assert (c["tool"], c["encoding"], c["record_type"]) == ("dnscat2", "dnscat2", "-")


def test_read_scenario_queries_only_tunnel_and_background(tmp_path):
    folder = make_scenario(tmp_path, "query: aaaa.example.attack IN TXT\nquery: bbbb.example.attack. IN TXT\n")
    meta, tunnel, c = bk.read_scenario(folder)
    assert tunnel == sorted(["aaaa.example.attack", "bbbb.example.attack", "c\xe9d.example.attack"])
    assert c["background_names"] == 1 and c["background_queries"] == 1
    assert c["tunnel_queries"] == 4                       # answer packet not counted
    assert c["udp_queries"] == 4 and c["tcp_queries"] == 1
    assert c["plain_names"] == 2 and c["plain_in_log_share"] == 1.0
    assert c["nonprintable_share"] == pytest.approx(1 / 3)
    assert bk.check_ok(c)


def test_count_check_fails_when_log_misses_names(tmp_path):
    folder = make_scenario(tmp_path, "query: aaaa.example.attack IN TXT\n")
    _, _, c = bk.read_scenario(folder)
    assert c["plain_in_log_share"] == 0.5
    assert not bk.check_ok(c)


def test_unsafe_members_are_skipped(tmp_path):
    folder = make_scenario(tmp_path, "aaaa.example.attack bbbb.example.attack",
                           extra_members=[("../evil.pcap", b"not a pcap")])
    with tarfile.open(folder / f"{folder.name}_full_dataset.tar.gz") as tar:
        assert all(".." not in m.name for m in bk.safe_members(tar))
    _, _, c = bk.read_scenario(folder)                     # the bad member is never parsed
    assert c["pcaps"] == 1


def test_views_strip_domain_cut_and_remove_cic():
    long = "x" * 50 + ".example.attack"
    v = bl.views_of(["abc.example.attack", "ABC.example.attack", long, "known.example.attack"],
                    known={"known.example.attack"})
    names1, removed1 = v["V1_matched"]
    assert removed1 == 1 and all(len(n) <= 41 for n in names1)
    assert "abc.example.attack" in names1 and "ABC.example.attack" in names1   # exact strings kept
    names2, _ = v["V2_no_domain"]
    assert "abc" in names2 and "x" * 41 in names2
    assert bl.strip_domain("example.attack") == ""


def test_cap_is_deterministic_and_bounded():
    names = [f"n{i}" for i in range(500)]
    a, b = bl.cap(names, 100), bl.cap(list(reversed(names)), 100)
    assert a == b and len(a) == 100 and len(set(a)) == 100
    assert bl.cap(names[:10], 100) == sorted(names[:10])


def test_frozen_check_reports_differences():
    assert bl.check_frozen({"a": "1", "b": "2"}, hasher=lambda p: "1") == [("b", "2", "1")]
    assert set(bl.FROZEN) >= {"results/tables/robust_selection.json", "src/robust/models.py"}


def test_gate_flags_any_difference():
    ref = pd.DataFrame({"seed": [42, 42], "model": ["a", "b"], "test": "cic_test",
                        "recall": [1.0, 1.0], "fpr": [0.001, 0.002], "roc_auc": [1.0, 1.0]})
    rows = [{"seed": 42, "model": "a", "test": "cic_test", "recall": 1.0, "fpr": 0.001, "roc_auc": 1.0},
            {"seed": 42, "model": "b", "test": "cic_test", "recall": 1.0, "fpr": 0.003, "roc_auc": 1.0}]
    g = bl.gate(rows, ref)
    assert g["ok"].tolist() == [True, False]


def test_fit_is_called_only_on_cic():
    """Every .fit call of the scorer sits in fit_seed, which receives CIC data only."""
    tree = ast.parse((ROOT / "src" / "experiments" / "blind_korving.py").read_text(encoding="utf-8"))
    fits = []
    for fn in [n for n in ast.walk(tree) if isinstance(n, ast.FunctionDef)]:
        for node in ast.walk(fn):
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == "fit":
                fits.append(fn.name)
    assert fits and set(fits) == {"fit_seed"}
    params = [a.arg for a in next(n for n in ast.walk(tree)
                                  if isinstance(n, ast.FunctionDef) and n.name == "fit_seed").args.args]
    assert params == ["names", "y", "base_cic", "cfg", "seed", "runs"]


def test_download_list_only_archives_and_metadata():
    tree = [{"path": "dns_tunnel_c2/x1/.metadata", "type": "blob", "size": 5},
            {"path": "dns_tunnel_c2/x1/x1_full_dataset.tar.gz", "type": "blob", "size": 9},
            {"path": "dns_tunnel_c2/x1/Vagrantfile", "type": "blob", "size": 3},
            {"path": "scenario/x.yaml", "type": "blob", "size": 3},
            {"path": "dns_tunnel_c2/x1", "type": "tree"}]
    assert wanted(tree) == [("dns_tunnel_c2/x1/.metadata", 5), ("dns_tunnel_c2/x1/x1_full_dataset.tar.gz", 9)]


def test_no_process_or_shell_in_data_modules():
    for mod in ("build_korving_table.py", "download_korving.py"):
        src = (ROOT / "src" / "data" / mod).read_text(encoding="utf-8")
        assert "subprocess" not in src and "os.system" not in src and "extractall" not in src
