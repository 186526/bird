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


def files(suite):
    """The load scripts in a suite, in the order of their names."""
    return [name for name in SCRIPTS if os.path.isfile(os.path.join(suite, name + ".py"))]


def options(tree):
    """The program options of the parser in a source."""
    found = set()
    for node in ast.walk(tree):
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
        tree = ast.parse(self.text, filename=name + ".py")
        self.options = options(tree) | self.shared(suite)
        self.loads = self.listed(tree)
        # Grouped scripts share their daemon across a set of predicates. Keep
        # that default, but permit an explicit LOAD:RUN to select one predicate.
        self.selectable = self.loads or self.grouped(tree)

    def shared(self, suite):
        """Options which the meter entrance adds to this script."""
        found = set()
        for option, module in SHARED.items():
            if self.family == "meter" and re.search(rf"from {module[:-3]} import .*\bmain\b", self.text):
                if option in options(ast.parse(Path(suite, module).read_text())):
                    found.add(option)
        return found

    def numbers(self):
        """The numbers of `parse_arguments` after its description and loads."""
        found = re.search(r"parse_arguments\(__doc__, LOADS((?:, [a-z_]+=\d[\d_]*)*)\)", self.text)
        return {name: int(value.replace("_", "")) for name, value in re.findall(r"([a-z_]+)=(\d[\d_]*)",
                                                                                 found.group(1) if found else "")}

    @staticmethod
    def listed(tree):
        """Phase functions are registered in LOADS in execution order."""
        for node in tree.body:
            if isinstance(node, ast.Assign) and any(isinstance(target, ast.Name) and target.id == "LOADS"
                                                    for target in node.targets):
                return [entry.id for entry in node.value.elts]
        return []

    def grouped(self, tree):
        """Read the positional names accepted by the other suite parsers."""
        if self.name == "bgp_shapes":
            return [node.name[6:] for node in tree.body
                    if isinstance(node, ast.FunctionDef) and node.name.startswith("shape_")]
        if self.name == "monitoring":
            for node in ast.walk(tree):
                if (isinstance(node, ast.For) and isinstance(node.target, ast.Name)
                        and node.target.id == "test" and isinstance(node.iter, ast.Tuple)):
                    return [entry.id for entry in node.iter.elts]
        if self.name in ("filters", "filter_shapes"):
            for node in tree.body:
                if (isinstance(node, ast.Assign) and isinstance(node.targets[0], ast.Name)
                        and node.targets[0].id == "TESTS"):
                    names = [key.value for key in node.value.keys]
                    if self.name == "filters":
                        names.append("filter of a pipe")
                    return names
        return []


def arguments_for(load, name, impl, extra, repeat):
    """Options of a script, one load of it, and the one program of a round."""
    args = list(extra)
    if "--only" in load.options and impl in ("ref", "new"):
        args += ["--only", impl]
    if repeat is not None and "--repeat" in load.options:
        args += ["--repeat", str(repeat)]
    return args + ([name] if name and name in load.selectable else [])
