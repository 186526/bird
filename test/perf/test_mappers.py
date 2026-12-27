"""Use the external suite's real meters and a short-lived local process."""
import json
from pathlib import Path
import subprocess
import tempfile
from types import SimpleNamespace
import unittest

import matrix
import measure


class MeterTest(unittest.TestCase):
    def test_final_values(self):
        with tempfile.TemporaryDirectory() as directory:
            samples = Path(directory) / "samples.jsonl"
            adapters = measure.setup(Path(matrix.SUITE))
            args = SimpleNamespace(name="checks", impl="new", samples=samples)
            base, _ = adapters.instrument(args)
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
                finally:
                    process.terminate()
                    process.wait(timeout=3)
            peers, plain = map(json.loads, samples.read_text().splitlines())
            self.assertEqual(peers["wall"], .5)
            self.assertEqual(peers["extra"]["busy until s"], .25)
            self.assertEqual(peers["extra"]["packets"], 17)
            self.assertEqual(plain["wall"], 1)


if __name__ == "__main__":
    unittest.main()
