"""Guard: nothing in src/response may execute commands or touch the network.

The alert layer and the planner only write recommendations. This test parses
every module of src/response and fails on imports of command, process,
socket or network modules, and on calls such as os.system, eval or exec.
"""
import ast
from pathlib import Path

RESPONSE_DIR = Path(__file__).resolve().parents[1] / "src" / "response"

FORBIDDEN_MODULES = {
    "subprocess", "os", "socket", "ssl", "http", "urllib", "urllib3", "requests", "httpx",
    "aiohttp", "ftplib", "smtplib", "telnetlib", "paramiko", "fabric", "pexpect", "ctypes",
    "multiprocessing", "asyncio", "shutil", "webbrowser", "pty", "winreg", "_winapi",
}
FORBIDDEN_CALLS = {"system", "popen", "spawn", "spawnl", "spawnv", "execv", "execve",
                   "startfile", "eval", "exec", "__import__", "compile"}


def modules():
    files = sorted(RESPONSE_DIR.glob("*.py"))
    assert files, "src/response has no modules"
    return files


def violations(path):
    tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
    found = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for a in node.names:
                if a.name.split(".")[0] in FORBIDDEN_MODULES:
                    found.append(f"import {a.name}")
        elif isinstance(node, ast.ImportFrom):
            if node.module and node.module.split(".")[0] in FORBIDDEN_MODULES:
                found.append(f"from {node.module} import ...")
        elif isinstance(node, ast.Call):
            f = node.func
            name = f.attr if isinstance(f, ast.Attribute) else getattr(f, "id", None)
            if name in FORBIDDEN_CALLS:
                found.append(f"call {name}()")
    return found


def test_no_command_or_network_code_in_response_package():
    bad = {p.name: v for p in modules() if (v := violations(p))}
    assert not bad, f"forbidden code in src/response: {bad}"


def test_guard_detects_forbidden_code(tmp_path):
    p = tmp_path / "bad.py"
    p.write_text("import subprocess\nfrom socket import socket\nimport os\nos.system('x')\n",
                 encoding="utf-8")
    v = violations(p)
    assert "import subprocess" in v and "import os" in v
    assert any(x.startswith("from socket") for x in v) and "call system()" in v
