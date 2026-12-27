"""Instrument the suite's own meters in one isolated measurement process."""
import json
from pathlib import Path
import time


def cpu_time(meter):
    return time.clock_gettime((~meter.pid << 3) | 2)


def memory(pid):
    with open(f"/proc/{pid}/status") as stream:
        return {line.split(":")[0]: int(line.split()[1]) / 1024
                for line in stream if line.startswith(("VmRSS:", "VmSwap:", "VmHWM:"))}


def instrument(args):
    import bgp_table
    import phases

    sequence = 0

    def record(phase, wall, cpu, sizes, extra=None):
        nonlocal sequence
        sequence += 1
        sample = dict(load=args.name, impl=args.impl, phase=phase, phase_no=sequence,
                      wall=wall, cpu=cpu, rss=sizes.get("VmRSS"), swap=sizes.get("VmSwap"),
                      hwm=sizes.get("VmHWM"), extra=extra or {})
        with Path(args.samples).open("a") as stream:
            print(json.dumps(sample), file=stream)

    bgp_table.Meter.cpu_time = phases.Meter.cpu_time = cpu_time
    original = bgp_table.Meter.report
    later = bgp_table.Meter.note_later_memory
    phase_end = phases.Meter.report
    finished = phases.Finished.__init__

    def report(meter, what, until=None):
        sizes = memory(meter.pid)
        original(meter, what, until)
        values = {unit: runs[meter.impl][-1] for unit, runs in meter.results[what].items()
                  if meter.impl in runs}
        record(what, values.pop("s"), values.pop("s of CPU"), sizes, values)

    def residual(meter, what, seconds=1.5):
        later(meter, what, seconds)
        record(what + " later", None, None, memory(meter.pid))

    def phase_report(meter, what):
        sizes = memory(meter.pid)
        phase_end(meter, what)
        values = meter.results[-1][1]
        record(what, values["time"] / 1000, values["cpu"] / 1000, sizes, values)

    def program_end(meter, what, values):
        finished(meter, what, values)
        record(what, values["time"] / 1000, values["cpu"] / 1000,
               {"VmHWM": values.get("peak")}, values)

    bgp_table.Meter.report = report
    bgp_table.Meter.note_later_memory = residual
    phases.Meter.report = phase_report
    phases.Finished.__init__ = program_end
    return bgp_table, phases
