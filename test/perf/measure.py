#!/usr/bin/env python3
"""Run the loads of `../BIRD2-Rust/tests/perf` with four programs, one DUT at a time.

    measure.py --ref BIRD [--new BIRD] [--rust BIRD] [--bird3 BIRD]
               [--suite DIR] [--out DIR] [--repeat 3] [--select LOAD[:RUN]]
               [--timeout MINUTES] [-- OPTIONS]

`--ref` is the original and is the neighbor of every load; only the DUT changes.
`--new`, `--rust` and `--bird3` are existing programs; nothing is built here. Programs
which are not given are not measured, and a missing round stays missing, never zero.

A round imports one load script in a worker and replaces its BGP `compare`, its meter
`main`, or its phases lab and `run_loads`. `--only` and `--repeat` are given only to a
script which takes them.
"""

import argparse
import fcntl
import json
import math
import os
import signal
import subprocess
import sys
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE)]
import matrix  # noqa: E402
import report  # noqa: E402

PROGRAMS = ("ref", "new", "rust", "bird3")
PYTHON = sys.executable


def version(binary):
    try:
        result = subprocess.run([str(binary), "--version"], capture_output=True, text=True, timeout=10)
        return (result.stdout or result.stderr).strip()
    except (OSError, subprocess.TimeoutExpired) as error:
        return f"cannot run {binary}: {error}"


def programs(args):
    found = {"ref": Path(args.ref).resolve()}
    for name in ("new", "rust", "bird3"):
        if getattr(args, name):
            found[name] = Path(getattr(args, name)).resolve()
    for name, path in found.items():
        if not path.is_file() or not os.access(path, os.X_OK):
            raise SystemExit(f"--{name}: {path} is not an executable program")
    for name in ("new", "rust", "bird3"):
        if name in found and found[name] == found["ref"]:
            raise SystemExit(f"--{name} is the same file as --ref")
    return found


def tail(log, lines=3):
    try:
        return " / ".join(log.read_text(errors="replace").splitlines()[-lines:])
    except OSError:
        return ""


class Round:
    """One load file with one DUT, in a worker."""

    def __init__(self, run, file, load, impl, pass_no, number):
        self.run, self.file, self.load, self.impl = run, file, load, impl
        self.pass_no, self.number = pass_no, number
        self.tag = f"{file}-{load or 'all'}-{impl}-{pass_no}.{number}"
        self.work = run.args.work / self.tag
        self.log, self.samples = self.work / "output.log", self.work / "samples.jsonl"

    def command(self):
        bins = {name: str(path) for name, path in self.run.bins.items()}
        args = matrix.arguments_for(self.run.loads[self.file], self.load, "new", self.run.args.options, None)
        return ["unshare", "-Urnmpf", "--mount-proc", "--kill-child", PYTHON, str(HERE / "measure.py"), "--worker", "--name", self.load or self.file, "--impl", self.impl,
                "--bins", json.dumps(bins), "--samples", str(self.samples), "--suite", str(self.run.args.suite),
                *(["--cli-timeout", str(self.run.args.cli_timeout)] if self.run.args.cli_timeout else []),
                self.file, "--", *args]

    def execute(self):
        self.work.mkdir(parents=True)
        env = dict(os.environ, NETLAB_INSIDE="1", PYTHONPATH=os.pathsep.join(filter(None, (os.environ.get("PYTHONPATH"), str(HERE)))))
        command = self.command()
        start = time.monotonic()
        with open(self.log, "wb") as out, open(self.work / "stderr.log", "wb") as err:
            proc = subprocess.Popen(command, stdin=subprocess.DEVNULL, stdout=out, stderr=err, env=env,
                                    cwd=self.work, start_new_session=True)
            try:
                code = proc.wait(timeout=self.run.args.timeout * 60)
            except (subprocess.TimeoutExpired, KeyboardInterrupt) as error:
                os.killpg(proc.pid, signal.SIGKILL)
                proc.wait()
                if isinstance(error, KeyboardInterrupt):
                    raise
                raise RuntimeError(f"timeout after {self.run.args.timeout} minutes: {tail(self.log)}") from error
            finally:
                runtime = {"command": command, "exit_code": proc.returncode, "seconds": time.monotonic() - start}
                (self.work / "runtime.json").write_text(json.dumps(runtime, indent=2))
        if code:
            raise RuntimeError(f"the load has failed ({code}): {tail(self.work / 'stderr.log') or tail(self.log)}")
        if not self.samples.is_file():
            raise RuntimeError(f"no measured value: {tail(self.log)}")
        found = [json.loads(line) for line in self.samples.read_text().splitlines() if line.strip()]
        if not found:
            raise RuntimeError(f"no phase was measured: {tail(self.log)}")
        return [{**sample, "impl": sample.get("impl") or self.impl} for sample in found]


class Runner:
    """All passes of all load files and each program."""

    def __init__(self, args, bins):
        self.args, self.bins = args, bins
        self.samples, self.failures, self.rounds = [], [], []
        self.loads = {name: matrix.Load(args.suite, name) for name in matrix.files(args.suite)}

    def selection(self):
        names = matrix.files(self.args.suite)
        unknown = set(s.split(":", 1)[0] for s in self.args.select) - set(names)
        if unknown:
            raise SystemExit(f"--select: no such loads: {', '.join(sorted(unknown))}")
        chosen = [s.split(":", 1)[0] for s in self.args.select]
        found = []
        for name in names:
            if chosen and name not in chosen:
                continue
            load = self.loads[name]
            wanted = [s.split(":", 1)[1] for s in self.args.select if s.startswith(name + ":")]
            loads = wanted or load.loads or [""]
            unknown = set(wanted) - set(load.selectable)
            if unknown:
                raise SystemExit(f"--select: {name} has no loads: {', '.join(sorted(unknown))}")
            found.append((name, loads))
        return found

    def go(self):
        try:
            for file, loads in self.selection():
                self.measure(file, loads)
            self.failures.extend(self.unmeasured())
        except KeyboardInterrupt:
            self.failures.append({"what": "stopped"})
            report.make(self.args.out, self.environment(), self.samples, self.failures)
            print("stopped", file=sys.stderr)
            return 130
        result = report.make(self.args.out, self.environment(), self.samples, self.failures)
        if not self.samples:
            print("no measurement at all", file=sys.stderr)
            return 1
        print(f"{len(self.samples)} samples of {len({s['load'] for s in self.samples})} loads in {self.args.out}")
        return 1 if result["failures"] or result["missing"] else 0

    def measure(self, file, loads):
        programs = [name for name in PROGRAMS if name in self.bins]
        for pass_no in range(1, self.args.repeat + 1):
            for number, load in enumerate(loads, 1):
                offset = (pass_no + number - 2) % len(programs)
                for impl in programs[offset:] + programs[:offset]:
                    print(f"{file}{':' + load if load else ''}, {impl}, {pass_no}/{self.args.repeat}", flush=True)
                    start = time.monotonic()
                    try:
                        found = Round(self, file, load, impl, pass_no, number).execute()
                    except (RuntimeError, OSError) as error:
                        reason = str(error) if isinstance(error, RuntimeError) else f"{type(error).__name__}: {error}"
                        self.failures.append({"load": load or file, "file": file, "impl": impl, "pass": pass_no,
                                              "round": number, "what": "failed", "reason": reason})
                        found = []
                    for sample in found:
                        self.samples.append({"load": sample.get("load") or load or file, "pass": pass_no,
                                             "round": number, "seconds": round(time.monotonic() - start, 1), **sample})
                self.rounds.append((file, load, pass_no, number))

    def unmeasured(self):
        empty = []
        for file, load, pass_no, number in self.rounds:
            name = f"{file}:{load}" if load else file
            measured = {s["impl"] for s in self.samples if s["load"] == name and s["pass"] == pass_no}
            if measured:
                empty.extend({"load": name, "file": file, "impl": impl, "pass": pass_no, "round": number,
                              "what": "missing"} for impl in self.bins if impl not in measured)
        return empty

    def environment(self):
        return {
            "time": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
            "kernel": os.uname().release,
            "machine": os.uname().machine,
            "cpus": sorted(os.sched_getaffinity(0)) if hasattr(os, "sched_getaffinity") else [],
            "suite": str(self.args.suite),
            "select": self.args.select,
            "repeat": self.args.repeat,
            "timeout": self.args.timeout,
            "cli_timeout_seconds": self.args.cli_timeout,
            "options": self.args.options,
            "programs": {name: {"path": str(path), "version": version(path), "size": path.stat().st_size}
                         for name, path in self.bins.items()},
        }


def arguments():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--ref", required=True, help="the original, whose neighbors every load has")
    p.add_argument("--new", help="the DUT of this repository")
    p.add_argument("--rust", help="an existing executable of BIRD2-Rust")
    p.add_argument("--bird3", help="an existing executable of BIRD 3")
    p.add_argument("--suite", default=str(matrix.SUITE), help="the loads of the benchmarks")
    p.add_argument("--out", help="directory of the results (default: the session storage, or /tmp)")
    p.add_argument("--repeat", type=int, default=3, help="passes of all programs (default 3)")
    p.add_argument("--select", nargs="*", default=[], metavar="LOAD[:RUN]", help="load scripts, or one load of one")
    p.add_argument("--timeout", type=float, default=120, help="minutes of one round (default 120)")
    p.add_argument("--cli-timeout", type=float, help="override the suite's control reply timeout in seconds")
    p.add_argument("rest", nargs=argparse.REMAINDER, metavar="OPTIONS", help="options of the load files")
    args = p.parse_args()
    if args.repeat < 1:
        p.error("--repeat must be at least 1")
    if args.timeout <= 0:
        p.error("--timeout must be positive")
    if args.cli_timeout is not None and not (0 < args.cli_timeout < math.inf):
        p.error("--cli-timeout must be positive and finite")
    args.suite = str(Path(args.suite).resolve())
    if not os.path.isdir(args.suite):
        p.error(f"no loads in {args.suite}")
    args.options = args.rest[1:] if args.rest[:1] == ["--"] else args.rest
    if not args.out:
        base = os.environ.get("BB_THREAD_STORAGE") or os.environ.get("PASEO_THREAD_STORAGE") or "/tmp"
        args.out = str(Path(base) / "perf" / time.strftime("%Y%m%d-%H%M%S"))
    args.out, args.work = Path(args.out).resolve(), Path(args.out).resolve() / "work"
    return args


def setup(suite):
    sys.path[:0] = [str(suite), os.path.join(str(suite), "..", "interop")]
    import mappers

    return mappers


def control_session(timeout):
    """Keep netlab's parser and one connection per command group."""
    import socket

    def session(node, commands):
        with socket.socket(socket.AF_UNIX) as client:
            client.settimeout(timeout)
            client.connect(node.path("ctl"))
            with client.makefile("rw", newline="\n") as stream:
                node._reply(stream)
                replies = []
                for query in commands:
                    stream.write(query + "\n")
                    stream.flush()
                    replies.append(node._reply(stream))
                return replies
    return session


def checked_sessions_cli(original, bird3, options):
    parser = argparse.ArgumentParser(add_help=False)
    parser.add_argument("--sessions", type=int, default=300)
    expected = parser.parse_known_args(options)[0].sessions

    def checked(node, command):
        if node.name != "server" or command not in ("enable own", "disable own", "reload out all"):
            return original(node, command)
        reload = command == "reload out all"
        if reload and bird3:
            command = "reload filters out all"
        reply = original(node, command)
        if not reply or any(code >= 8000 for code, _ in reply):
            raise RuntimeError(f"{command} failed: {reply[:3]}")
        if reload:
            protocols = {line.partition(":")[0] for code, line in reply if code == 15}
            missing = {f"c{index}" for index in range(expected)} - protocols
            if missing:
                raise RuntimeError(f"{command} missed {len(missing)} sessions")
        return reply

    return checked


def worker():
    """Import a load file, replace its meters and entry, then call its main."""
    p = argparse.ArgumentParser()
    p.add_argument("--worker", action="store_true")
    p.add_argument("--cli-timeout", type=float)
    p.add_argument("--name", required=True)
    p.add_argument("--impl", required=True)
    p.add_argument("--bins", required=True)
    p.add_argument("--samples", required=True)
    p.add_argument("--suite", required=True)
    p.add_argument("file")
    p.add_argument("options", nargs=argparse.REMAINDER)
    args = p.parse_args()
    suite = Path(args.suite).resolve()
    load = matrix.Load(str(suite), args.file)
    if args.name != args.file:
        args.name = f"{args.file}:{args.name}"
    mappers = setup(suite)
    bins = json.loads(args.bins)
    bgp, phases = mappers.instrument(args)
    if args.cli_timeout:
        import netlab
        netlab.Node.session = control_session(args.cli_timeout)
    options = args.options[1:] if args.options[:1] == ["--"] else args.options
    dut = bins[args.impl]
    if args.file == "bgp_sessions":
        import netlab
        netlab.Node.cli = checked_sessions_cli(netlab.Node.cli, args.impl == "bird3", options)
    # Always keep the original daemon on the other side of a session.
    if load.family == "phases":
        options = ["--new", dut, *options]
        original = phases.Lab

        def lab(binaries, *more):
            return original({**binaries, "ref": bins["ref"]}, *more)

        phases.Lab = lab
        run = phases.run_loads

        def run_loads(parsed, loads):
            # Select only the DUT while giving neighbor creation access to ref.
            def single(task):
                def execute(params, node, impl):
                    params.ref = bins["ref"]
                    return task(params, node, impl)
                execute.__name__ = task.__name__
                return execute
            return run(parsed, tuple(map(single, loads)))

        phases.run_loads = run_loads
    else:
        options = ["--ref", bins["ref"], "--new", dut, *options]
        bgp.compare = lambda parsed, run: run("new")

    sys.argv = [str(suite / (args.file + ".py")), *options]
    if args.file == "bgp_table":
        bgp.main()
    else:
        import runpy
        runpy.run_path(sys.argv[0], run_name="__main__")
    return 0


def stop(_signum, _frame):
    raise KeyboardInterrupt


def main():
    if sys.argv[1:2] == ["--worker"]:
        return worker()
    args = arguments()
    signal.signal(signal.SIGINT, stop)
    signal.signal(signal.SIGTERM, stop)
    args.out.mkdir(parents=True, exist_ok=True)
    args.work.mkdir(parents=True, exist_ok=True)
    lock = open(args.out / "lock", "w")
    try:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        raise SystemExit(f"{args.out} is used by another run")
    bins = programs(args)
    print("programs:", ", ".join(f"{name} {version(path)}" for name, path in bins.items()), flush=True)
    return Runner(args, bins).go()


if __name__ == "__main__":
    sys.exit(main())
