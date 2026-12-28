"""The panel runs these programs with python3 of the node: 3.6 on RHEL 8 and its clones."""

import ast
import importlib
import pkgutil
import re
import shlex

import pytest

import app
from app import awg_boot, cascade, cascade_awg, cascade_exit, cascade_lock

OWNER = "a" * 32
PARAMS = {"runtime_layout": 2, "runtime_owner": OWNER, "entry_ip": "192.0.2.1", "exit_ip": "192.0.2.2",
          "inner_net": "10.99.1.0/30", "gre_key": 7, "port": 2080}


def _programs():
    found = {}
    for module in pkgutil.iter_modules(app.__path__):
        for name, value in vars(importlib.import_module(f"app.{module.name}")).items():
            if isinstance(value, str) and re.search(r"^\s*(import|from) \w", value, re.M):
                try:
                    ast.parse(value)
                except SyntaxError:
                    continue  # a shell script
                found.setdefault(value, f"{module.name}.{name}")
    awg = PARAMS | cascade_awg.new_params() | {"entry_port": 51830, "exit_port": 51831}
    scripts = {
        "awg_boot": awg_boot.upgrade_command(),
        "lock": cascade_lock.recover(1, "true", OWNER, "true"),
        "check": cascade.build_check_command("ru"),
        **{f"{kind}-{side}": build(kind, params) for kind, params in (("gre", PARAMS), ("vless", PARAMS), ("awg", awg))
           for side, build in (("entry", lambda t, p: cascade_exit.entry_preflight(1, t, p)),
                               ("exit", lambda t, p: cascade_exit.preflight(1, t, p)))},
    }
    for label, script in scripts.items():
        for match in re.finditer(r"python3 (?:-u )?-c ", script):
            lexer = shlex.shlex(script[match.end():], posix=True, punctuation_chars=True)
            lexer.whitespace_split = True
            lexer.commenters = ""
            source = next(lexer)
            found.setdefault(source, f"{label}@{match.start()}")
    return found


PROGRAMS = _programs()
# newer than 3.6: keyword arguments and methods seen in the programs before
KEYWORDS = {"capture_output", "text", "missing_ok", "dirs_exist_ok"}
METHODS = {"fromisoformat", "removeprefix", "removesuffix", "time_ns", "get_running_loop"}


def test_all_kinds_of_programs_are_found():
    names = " ".join(PROGRAMS.values())
    for name in ("awg_boot", "lock", "check", "gre-entry", "gre-exit", "cascade_probe.", "cascade_http.", "cascade_routes."):
        assert name in names


@pytest.mark.parametrize("source", PROGRAMS, ids=PROGRAMS.values())
def test_program_runs_on_python_3_6(source):
    tree = ast.parse(source, feature_version=(3, 6))
    for node in ast.walk(tree):
        if isinstance(node, ast.Call):
            assert not KEYWORDS & {k.arg for k in node.keywords}, ast.unparse(node)
            assert not (isinstance(node.func, ast.Attribute) and node.func.attr in METHODS), ast.unparse(node)
        assert not isinstance(node, (ast.NamedExpr, ast.Match)), ast.unparse(node)


def test_start_time_of_the_gateway_keeps_nanoseconds():
    source = next(s for s, name in PROGRAMS.items() if name == "cascade_routes._READ")
    lines = source[source.index("whole, _, fraction"):source.index("if meta.st_mtime > started")]
    for value, expected in (("2026-12-28T19:49:39.5Z", .5), ("2026-12-28T19:49:39.034714342Z", .034714342),
                            ("2026-12-28T19:49:39Z", 0)):
        scope = {"container": {"State": {"StartedAt": value}}}
        exec("import calendar, time\n" + lines, scope)  # noqa: S102 - our own program
        assert scope["started"] == pytest.approx(1798487379 + expected, abs=1e-6)
