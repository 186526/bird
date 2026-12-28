#!/usr/bin/env python3
"""Compare live ROA decisions before and after changing individual sources."""
from pathlib import Path
import re
from tempfile import TemporaryDirectory
import time

from compiler import check, start, stop, wait_ready


CONFIG = """
router id 192.0.2.1;
protocol device {}
roa4 table r4;
roa6 table r6;
protocol static parent4 { roa4 { table r4; };
  route 10.0.0.0/8 max 32 as 42;
  route 10.1.0.0/16 max 24 as 43;
  route 10.1.0.0/16 max 16 as 42;
}
protocol static duplicate4 { roa4 { table r4; }; route 10.0.0.0/8 max 32 as 42; }
protocol static child4 { roa4 { table r4; }; route 10.1.2.0/24 max 32 as 0; }
protocol static parent6 { roa6 { table r6; };
  route 2001:db8::/33 max 128 as 42;
  route 2001:db8:1:2::/64 max 64 as 43;
  route 2001:db8:1:2::1/128 max 128 as 44;
}
"""


def expect(command, prefix, asn, expected):
    table = "r6" if ":" in prefix else "r4"
    query = f"eval roa_check({table}, {prefix}, {asn}) = ROA_{expected}"
    for _ in range(100):
        reply = command(query)
        if reply.strip().endswith("TRUE"):
            return
        time.sleep(.02)
    raise RuntimeError((query, reply))


def exercise(command):
    expect(command, "10.1.2.0/24", 42, "VALID")
    expect(command, "10.1.2.0/24", 43, "VALID")
    expect(command, "10.1.2.0/25", 43, "INVALID")
    expect(command, "10.1.2.0/24", 0, "INVALID")
    expect(command, "11.0.0.0/8", 42, "UNKNOWN")
    expect(command, "2001:db8:1:2::1/128", 42, "VALID")
    expect(command, "2001:db8:1:2::1/128", 43, "INVALID")
    expect(command, "2001:db8:1:2::1/128", 44, "VALID")
    expect(command, "2001:db8:8000::/33", 42, "UNKNOWN")
    check("ROA index r6: 3 records" in command("show memory"), "inactive IPv6 index")
    command("disable parent4")
    expect(command, "10.1.2.0/24", 43, "INVALID")
    expect(command, "10.1.2.0/24", 42, "VALID")
    command("disable duplicate4")
    expect(command, "10.1.2.0/24", 42, "INVALID")
    command("disable child4")
    expect(command, "10.1.2.0/24", 42, "UNKNOWN")
    command("disable parent6")
    expect(command, "2001:db8:1:2::1/128", 44, "UNKNOWN")
    command("enable parent6")
    expect(command, "2001:db8:1:2::1/128", 44, "VALID")


def large_config():
    routes = "\n".join(f"route 100.{slot >> 8}.{slot & 255}.0/24 max 32 as 65001;"
                       for slot in range(65535))
    return CONFIG + """
protocol static bulk4 { disabled; roa4 { table r4; };
""" + routes + """
}
protocol static boundary4 { disabled; roa4 { table r4; };
  route 100.1.0.0/16 max 24 as 65002;
}
protocol static short4 { disabled; roa4 { table r4; };
  route 0.0.0.0/0 max 20 as 65003;
  route 100.0.0.0/8 max 32 as 65004;
  route 100.0.0.0/15 max 32 as 65005;
}
protocol static narrow4 { disabled; roa4 { table r4; };
  route 101.2.0.0/17 max 31 as 65006;
  route 101.2.3.4/32 max 32 as 65007;
}
"""


def wait_directory(command, records, active):
    deadline = time.monotonic() + 10
    while time.monotonic() < deadline:
        response = command("show memory")
        result = re.search(r"ROA index r4: (\d+) records, (\d+) bytes, .*direct /16 (\d+)", response)
        if result and int(result[1]) == records and bool(int(result[3])) == active:
            return int(result[2])
        time.sleep(.02)
    raise RuntimeError(response)


def exercise_directory(command):
    command("enable bulk4")
    wait_directory(command, 65535, False)
    expect(command, "100.1.2.0/24", 65001, "VALID")
    command("enable boundary4")
    wait_directory(command, 65536, True)
    expect(command, "100.1.2.0/24", 65001, "VALID")
    expect(command, "100.1.2.0/24", 65002, "VALID")
    expect(command, "100.1.2.0/25", 65002, "INVALID")
    expect(command, "100.1.2.0/24", 0, "INVALID")
    expect(command, "100.255.255.0/24", 65001, "UNKNOWN")
    command("enable short4")
    wait_directory(command, 65539, True)
    expect(command, "0.0.0.0/0", 65003, "VALID")
    expect(command, "100.1.0.0/16", 65002, "VALID")
    expect(command, "100.1.16.0/20", 65003, "VALID")
    expect(command, "100.1.2.0/24", 65004, "VALID")
    expect(command, "100.1.2.0/24", 65005, "VALID")
    expect(command, "100.2.2.0/24", 65005, "INVALID")
    command("disable short4")
    command("disable boundary4")
    wait_directory(command, 65535, True)
    for _ in range(2):
        command("enable narrow4")
        expect(command, "101.2.3.4/32", 65007, "VALID")
        expect(command, "101.2.3.4/32", 65006, "INVALID")
        expect(command, "101.2.3.4/31", 65006, "VALID")
        command("disable narrow4")
        expect(command, "101.2.3.4/32", 65007, "UNKNOWN")
    command("disable bulk4")
    check(wait_directory(command, 0, False) == 0, "empty IPv4 index retained pages")


def compiled_lookup(tmp, backend):
    config = tmp / "bird.conf"
    code = f'filter compiler "{backend}"; filter compiler mode sync;\n' + CONFIG + """
protocol static candidates { ipv4;
  route 10.1.2.0/24 blackhole;
  route 10.1.2.128/25 blackhole;
  route 192.0.2.0/24 blackhole;
}
filter authorized { if roa_check(r4, net, 43) = ROA_VALID then accept; reject; }
filter invalid_origin { if roa_check(r4, net, 43) = ROA_INVALID then accept; reject; }
filter no_record { if roa_check(r4, net, 43) = ROA_UNKNOWN then accept; reject; }
"""
    config.write_text(code)
    proc, command = start(Path.cwd(), tmp, tmp / "cache", config)
    try:
        wait_ready(proc, tmp / "ctl")
        expect(command, "10.1.2.0/24", 43, "VALID")
        for name in ("authorized", "invalid_origin", "no_record"):
            reply = command(f"show route count filter {name}")
            check("1 of 3 routes" in reply, reply)
        state = command("show memory")
        check("loaded 3," in state and re.search(r"batches [1-9]", state), state)
        command("disable parent4")
        expect(command, "10.1.2.0/24", 43, "INVALID")
        check("2 of 3 routes" in command("show route count filter invalid_origin"), "stale ROA result")
        config.write_text(code.replace("43) = ROA_VALID", "42) = ROA_VALID"))
        check("Reconfigur" in command("configure"), "ROA reload failed")
        reply = command("show route count filter authorized")
        check("2 of 3 routes" in reply, reply)
        if backend == "llvm-aot":
            state = command("show memory")
            check("hits 3, misses 0, failed 0" in state, state)
        check("Reconfigur" in command("configure undo"), "ROA undo failed")
        check("10.1.2.128/25" not in command("show route filter authorized"), "stale origin")
    finally:
        stop(proc)


if __name__ == "__main__":
    for backend in ("dummy", "llvm-aot"):
        with TemporaryDirectory() as directory:
            compiled_lookup(Path(directory), backend)
    with TemporaryDirectory() as directory:
        tmp = Path(directory)
        config = tmp / "bird.conf"
        config.write_text(large_config())
        proc, command = start(Path.cwd(), tmp, tmp / "cache", config)
        try:
            wait_ready(proc, tmp / "ctl")
            exercise(command)
            exercise_directory(command)
        finally:
            stop(proc)
