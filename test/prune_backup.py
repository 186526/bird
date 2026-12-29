"""Check candidate promotion across multiple prune events on a large table."""
from ipaddress import IPv4Address
from pathlib import Path
from tempfile import TemporaryDirectory

from cache_gc import expect
from compiler import start, stop, wait_ready


def configuration(guard):
    routes = "\n".join(
        f"route {IPv4Address('10.0.0.0') + index}/32 blackhole;"
        for index in range(4096)
    )
    return f"""
router id 192.0.2.1;
ipv4 table master4 {{ trie on; }};
protocol device {{}}
{guard}
protocol static preferred_paths {{
    ipv4 {{ preference 150; }};
    {routes}
}}
protocol static backup_paths {{
    ipv4 {{ preference 100; }};
    {routes}
}}
"""


def exercise(home, guard):
    config = home / "bird.conf"
    config.write_text(configuration(guard))
    process, query = start(Path.cwd(), home, home / "cache", config)
    try:
        wait_ready(process, home / "ctl")
        expect(query, "show route table master4 count", r"\b8192 of 8192 routes")
        expect(query, "show route table master4 primary protocol preferred_paths count", r"\b4096 of ")
        expect(query, "show route table master4 where net.len = 32 count",
               r"\b8192 of 8192 routes for 4096 networks")
        query("disable preferred_paths")
        expect(query, "show route table master4 count", r"\b4096 of 4096 routes")
        expect(query, "show route table master4 primary protocol backup_paths count", r"\b4096 of ")
        query("disable backup_paths")
        expect(query, "show route table master4 count", r"\b0 of 0 routes")
        query("enable backup_paths")
        expect(query, "show route table master4 count", r"\b4096 of 4096 routes")
        query("enable preferred_paths")
        expect(query, "show route table master4 primary protocol preferred_paths count", r"\b4096 of ")
        query("disable preferred_paths")
        expect(query, "show route table master4 primary protocol backup_paths count", r"\b4096 of ")
    finally:
        stop(process)


if __name__ == "__main__":
    for guard in [
        "",
        "protocol static limit_guard { ipv4 { export limit 30 action warn; }; }",
        """ipv4 table copy4;
        protocol pipe limited { table master4; peer table copy4;
            import none; export all; export limit 9000 action block; }""",
    ]:
        with TemporaryDirectory() as home:
            exercise(Path(home), guard)
