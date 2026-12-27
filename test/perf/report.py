"""Raw samples, medians and ratios of the four-program benchmarks.

A sample has `load`, `phase`, `phase_no`, `impl`, `pass`, `round`, `wall` and `cpu` in
seconds, `rss`, `swap` and `hwm` in megabytes, plus `extra`, which holds the values a
load measured itself, such as routes left after a withdrawal. A phase without a value
stays empty; no missing measurement becomes zero.

In each pass a round is the position of a load. A phase of a round is the median of its
samples, the value of a phase is the median of its rounds, and the value of a run is
the median of its passes. A DUT has a ratio to each other program; the original has a
ratio to each DUT. A ratio without both values is empty.
"""

import csv
import json
import statistics
from pathlib import Path

UNITS = ("wall", "cpu", "rss", "swap", "hwm")
ORDER = ("ref", "new", "rust", "bird3")
DUTS = ("new", "rust", "bird3")


def group(samples):
    """Samples by load, program, pass, round and phase."""
    found = {}
    for sample in samples:
        by_phase = found.setdefault(sample["load"], {}).setdefault(sample["impl"], {}).setdefault(
            (sample["pass"], sample["round"]), {})
        by_phase.setdefault((sample.get("phase_no", 0), sample["phase"]), []).append(sample)
    return found


def median(values):
    found = [value for value in values if value is not None]
    return statistics.median(found) if found else None


def names(samples):
    """Every value of a round's phase: the units and the values of the load."""
    return list(dict.fromkeys([*UNITS, *(name for s in samples for name in s.get("extra") or {})]))


def round_values(samples):
    """Medians of the samples of one phase in one round."""
    found = names(samples)
    values = {name: median([s.get(name) for s in samples]) for name in UNITS}
    values.update({name: median([(s.get("extra") or {}).get(name) for s in samples])
                   for name in found if name not in UNITS})
    return values


def run_medians(rounds, phase):
    """A phase's median: rounds, then passes."""
    passes = {}
    for pass_no in sorted({key[0] for key in rounds}):
        found = [round_values(by_phase[phase]) for (p, _round), by_phase in rounds.items() if p == pass_no and phase in by_phase]
        if found:
            passes[pass_no] = {name: median([row[name] for row in found]) for name in names_of(found)}
    return {name: median([row.get(name) for row in passes.values()]) for name in names_of(passes.values())} if passes else {}


def names_of(rows):
    return list(dict.fromkeys(name for row in rows for name in row))


def ratios(medians, programs):
    """Every DUT to every other program, and the original to every DUT."""
    found = {}
    for name in programs:
        bases = [base for base in programs if base != name]
        for base in bases:
            found[f"{name}/{base}"] = {unit: ratio(medians[name].get(unit), medians[base].get(unit)) for unit in UNITS}
    return found


def ratio(value, base):
    return value / base if value is not None and base else None


def phase_rows(load, programs):
    """Medians and ratios of the phases of a load, and its missing rounds."""
    present = [name for name in ORDER if name in programs]
    phases = sorted({phase for found in programs.values() for by_phase in found.values() for phase in by_phase})
    rounds = sorted({key for found in programs.values() for key in found})
    table, missing = [], []
    for phase in phases:
        medians = {name: run_medians(programs[name], phase) for name in present}
        found = ratios(medians, present)
        for name in present:
            if not any(value is not None for value in medians[name].values()):
                continue
            table.append({"load": load, "phase": phase[1], "phase_no": phase[0], "impl": name, **medians[name],
                          **{f"ratio_{name}_{base}_{unit}": found[f"{name}/{base}"][unit]
                             for base in present if base != name for unit in UNITS}})
        for key in rounds:
            seen = any(phase in programs[name].get(key, {}) for name in present)
            if seen:
                missing.extend({"load": load, "phase": phase[1], "phase_no": phase[0], "pass": key[0],
                                "round": key[1], "impl": name}
                               for name in present if phase not in programs[name].get(key, {}))
    return table, missing


def write_csv(path, rows, fields):
    with open(path, "w", newline="") as f:
        writer = csv.DictWriter(f, fields, extrasaction="ignore")
        writer.writeheader()
        for row in rows:
            writer.writerow({key: ("" if row.get(key) is None else row[key]) for key in fields})


def make(root, environment, samples, failures):
    """Write raw samples, phase medians and a summary; return the summary."""
    root = Path(root)
    phases, missing = [], []
    for load, programs in sorted(group(samples).items()):
        rows, gaps = phase_rows(load, programs)
        phases.extend(rows)
        missing.extend(gaps)
    extras = [name for row in phases for name in row if name not in UNITS and not name.startswith("ratio_")
              and name not in ("load", "phase", "phase_no", "impl")]
    ratio_fields = [f"ratio_{name}_{base}_{unit}" for name in ORDER for base in ORDER if base != name for unit in UNITS]
    write_csv(root / "samples.csv", samples,
              ["load", "phase", "phase_no", "impl", "pass", "round", "seconds", *UNITS])
    write_csv(root / "phases.csv", phases,
              ["load", "phase", "phase_no", "impl", *UNITS, *dict.fromkeys(extras), *ratio_fields])
    summary = {"environment": environment, "phases": phases, "failures": failures, "missing": missing}
    (root / "summary.json").write_text(json.dumps(summary, indent=2, ensure_ascii=False))
    return summary
