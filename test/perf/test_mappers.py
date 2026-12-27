"""Use the external suite's real meters and a short-lived local process."""
import csv
import json
import os
from pathlib import Path
import subprocess
import tempfile
from types import SimpleNamespace
import unittest

import matrix
import measure
import report


class MeterTest(unittest.TestCase):
    def test_final_values(self):
        with tempfile.TemporaryDirectory() as directory:
            samples = Path(directory) / "samples.jsonl"
            adapters = measure.setup(Path(matrix.SUITE))
            args = SimpleNamespace(name="checks", impl="new", samples=samples)
            base, phases = adapters.instrument(args)
            import meter

            with subprocess.Popen(["sleep", "5"]) as process:
                try:
                    node = SimpleNamespace(impl="new", proc=process)
                    observer = meter.Meter(None, node)
                    try:
                        start = observer.samples[0][0]
                        observer.report("peers", until=start + .5, busy=start + .25, packets=17)
                    finally:
                        observer.counters.close()
                    plain = base.Meter(None, node)
                    try:
                        plain.report("plain", until=plain.t + 1)
                    finally:
                        plain.counters.close()
                    watched = phases.Meter(node)
                    try:
                        watched.report("phase")
                    finally:
                        if watched.counters:
                            for counters in watched.counters:
                                for descriptor in counters:
                                    os.close(descriptor)
                finally:
                    process.terminate()
                    process.wait(timeout=3)
            peers, plain, phase = map(json.loads, samples.read_text().splitlines())
            self.assertEqual(peers["wall"], .5)
            self.assertEqual(peers["extra"]["busy until s"], .25)
            self.assertEqual(peers["extra"]["packets"], 17)
            self.assertEqual(plain["wall"], 1)
            self.assertAlmostEqual(phase["cpu"] * 1000, phase["extra"]["cpu"])
            self.assertAlmostEqual(phase["wall"] * 1000, phase["extra"]["time"])
            self.assertGreaterEqual(phase["hwm"], phase["rss"])


class SelectionTest(unittest.TestCase):
    def test_grouped_loads(self):
        args = SimpleNamespace(suite=matrix.SUITE, select=[
            "filters:AS sets", "filter_shapes:many calls", "monitoring:mrt",
            "bgp_shapes:paths_sorted", "config_load:prefix_sets",
        ])
        runner = measure.Runner(args, {})
        for file, names in runner.selection():
            self.assertEqual(len(names), 1)
            self.assertIn(f"{file}:{names[0]}", args.select)
            self.assertEqual(matrix.arguments_for(runner.loads[file], names[0], "new", [], None), names)
        args.select = ["filters", "monitoring"]
        self.assertEqual(runner.selection(), [("filters", [""]), ("monitoring", [""])])
        args.select = ["monitoring:unknown"]
        with self.assertRaisesRegex(SystemExit, "unknown"):
            runner.selection()


class ReportTest(unittest.TestCase):
    def test_dispersion_and_missing(self):
        samples = [{"load": "idle:minimal", "phase": "start", "phase_no": 1, "impl": "ref",
                    "pass": iteration, "round": 1, "cpu": value, "extra": {"packets": 17}}
                   for iteration, value in enumerate((1, 100, 3), 1)]
        with tempfile.TemporaryDirectory() as directory:
            summary = report.make(directory, {"programs": {"ref": {}, "new": {}}}, samples, [])
            row, = summary["phases"]
            self.assertEqual((row["cpu"], row["cpu_passes"], row["cpu_mad"]), (3, 3, 2))
            self.assertIsNone(row["rss"])
            self.assertIsNone(row["ratio_ref_new_cpu"])
            self.assertEqual([(gap["impl"], gap["pass"]) for gap in summary["missing"]],
                             [("new", 1), ("new", 2), ("new", 3)])
            with (Path(directory) / "samples.csv").open() as stream:
                raw = next(csv.DictReader(stream))
                self.assertEqual(json.loads(raw["extra"]), {"packets": 17})


if __name__ == "__main__":
    unittest.main()
