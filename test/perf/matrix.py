"""The load scripts of `../BIRD2-Rust/tests/perf` and the arguments of each.

Each script is run as its own file expects it. The program options are read from the
script and from `meter.main`, which adds `--only` to the meter family. `--only` and
`--repeat` are given only to a script which takes them.
"""

import ast
import os
import re
from pathlib import Path

SUITE = os.path.normpath(os.path.join(os.path.dirname(os.path.abspath(__file__)), "../../../BIRD2-Rust/tests/perf"))
SCRIPTS = (
    "bfd_sessions", "bgp_replay", "bgp_sessions", "bgp_shapes", "bgp_table", "config_load", "distance_vector",
    "filter_shapes", "filters", "idle", "igp_shapes", "kernel_table", "monitoring", "monitoring_load", "ospf_area",
    "radv_ifaces", "roa_table", "show_routes", "unusual", "vpn_table",
)
BGP = ("bgp_replay", "bgp_sessions", "bgp_shapes", "bgp_table", "filter_shapes", "filters", "monitoring")
PHASES = ("config_load", "idle", "igp_shapes", "kernel_table", "monitoring_load", "roa_table", "show_routes", "unusual",
          "vpn_table")
SHARED = {"--only": "meter.py"}
PROGRAM_OPTIONS = {"--ref", "--new", "--ref-libs", "--only", "--repeat"}
LOAD_LIST = re.compile(r"^LOADS\s*=\s*\((.*?)\)\s*$", re.M | re.S)


def files(suite):
    """The load scripts in a suite, in the order of their names."""
    return [name for name in SCRIPTS if os.path.isfile(os.path.join(suite, name + ".py"))]


def options(text):
    """The program options of the parser in a source."""
    found = set()
    for node in ast.walk(ast.parse(text)):
        if (isinstance(node, ast.Call) and node.args and isinstance(node.args[0], ast.Constant)
                and node.args[0].value in PROGRAM_OPTIONS):
            found.add(node.args[0].value)
    return found


class Load:
    """A load script: its family, options, and the loads which run without an argument."""

    def __init__(self, suite, name):
        self.suite, self.name = suite, name
        with open(os.path.join(suite, name + ".py")) as f:
            self.text = f.read()
        self.family = "bgp_table" if name in BGP else "phases" if name in PHASES else "meter"
        self.options = options(self.text) | self.shared(suite)
        self.loads = self.listed()

    def shared(self, suite):
        """Options which the meter entrance adds to this script."""
        found = set()
        for option, module in SHARED.items():
            if self.family == "meter" and re.search(rf"from {module[:-3]} import .*\bmain\b", self.text):
                if option in options(Path(suite, module).read_text()):
                    found.add(option)
        return found

    def numbers(self):
        """The numbers of `parse_arguments` after its description and loads."""
        found = re.search(r"parse_arguments\(__doc__, LOADS((?:, [a-z_]+=\d[\d_]*)*)\)", self.text)
        return {name: int(value.replace("_", "")) for name, value in re.findall(r"([a-z_]+)=(\d[\d_]*)",
                                                                                 found.group(1) if found else "")}

    def listed(self):
        """The loads which run without an argument, in their order."""
        defined = set(re.findall(r"^def ([a-z][a-z0-9_]*)\(", self.text, re.M))
        found = []
        for match in LOAD_LIST.finditer(self.text):
            for word in re.findall(r"[a-z][a-z0-9_]*", match.group(1)):
                if word in defined and word not in found:
                    found.append(word)
        return found


def arguments_for(load, name, impl, extra, repeat):
    """Options of a script, one load of it, and the one program of a round."""
    args = list(extra)
    if "--only" in load.options and impl in ("ref", "new"):
        args += ["--only", impl]
    if repeat is not None and "--repeat" in load.options:
        args += ["--repeat", str(repeat)]
    return args + ([name] if name and name in load.loads else [])
