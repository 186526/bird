"""Check L3VPN target replacement, MPLS stripping and refresh in both families."""
import re
from pathlib import Path
from tempfile import TemporaryDirectory

from cache_gc import expect
from compiler import check, start, stop, wait_ready


def configuration(target):
    return f"""
router id 192.0.2.1;
protocol device {{}}
mpls domain labels;
mpls table labeltab;
ipv4 table red4; ipv6 table red6;
ipv4 table blue4; ipv6 table blue6;
vpn4 table shared4; vpn6 table shared6;
protocol l3vpn red {{
    ipv4 {{ table red4; }}; ipv6 {{ table red6; }};
    vpn4 {{ table shared4; }}; vpn6 {{ table shared6; import damping on; }};
    mpls {{ table labeltab; label policy aggregate; }};
    rd 65000:1; import target []; export target (rt, 65000, {target});
}}
protocol l3vpn blue {{
    ipv4 {{ table blue4; }}; ipv6 {{ table blue6; import damping on; }};
    vpn4 {{ table shared4; }}; vpn6 {{ table shared6; }};
    mpls {{ table labeltab; label policy prefix; }};
    rd 65000:2; import target [(rt, 65000, 1), (rt, 65000, 2)]; export target [];
}}
protocol static plain {{
    ipv4 {{ table red4; }};
    route 10.0.0.0/24 blackhole;
    route 10.0.1.0/24 blackhole;
    route 10.0.2.0/24 prohibit;
    route 10.0.3.0/24 blackhole {{ mpls_class = 42; }};
    route 10.0.4.0/24 blackhole {{ mpls_class = 42; }};
}}
protocol static tagged {{
    ipv6 {{ table red6; }};
    route 2001:db8::/48 blackhole {{
        bgp_ext_community.add((rt, 65000, 3));
        bgp_ext_community.add((ro, 65000, 5));
        bgp_local_pref = 178;
    }};
}}
"""


def verify_labels(query):
    result = query("show route table shared4 all")
    matches = re.findall(r"10\.0\.(\d+)\.0/24 mpls (\d+)", result)
    labels = {int(index): int(label) for index, label in matches}
    check(set(labels) == set(range(5)), result)
    check(labels[0] == labels[1] and labels[3] == labels[4], result)
    check(len(set(labels.values())) == 3, result)


def verify(query, target):
    for family in (4, 6):
        vpn = f"show route table shared{family} all"
        output = f"show route table blue{family} all"
        expect(query, vpn, r"mpls_label: \d+")
        expect(query, output, rf"\(rt, 65000, {target}\)")
        result = query(output)
        check("mpls_label:" not in result and "mpls_policy:" not in result, result)
        check(result.count("(rt, 65000,") == (5 if family == 4 else 1), result)
        if family == 4:
            verify_labels(query)
            for index, kind in enumerate(("blackhole", "blackhole", "prohibit")):
                route = query(f"show route table blue4 10.0.{index}.0/24 all")
                check(kind in route and f"(rt, 65000, {target})" in route, route)
        if family == 6:
            check("(ro, 65000, 5)" in result and "BGP.local_pref: 178" in result, result)


def exercise(home):
    config = home / "bird.conf"
    config.write_text(configuration(1))
    process, query = start(Path.cwd(), home, home / "cache", config)
    try:
        wait_ready(process, home / "ctl")
        verify(query, 1)
        config.write_text(configuration(2))
        query("configure")
        verify(query, 2)
        query("configure undo")
        verify(query, 1)
        for name, family in [("plain", 4), ("tagged", 6)]:
            query(f"disable {name}")
            expect(query, f"show route table blue{family} count", r"\b0 of 0 routes")
        expect(query, "show route table labeltab count", r"\b0 of 0 routes")
        query("enable plain")
        expect(query, "show route table labeltab count", r"\b3 of 3 routes")
        verify_labels(query)
    finally:
        stop(process)


if __name__ == "__main__":
    with TemporaryDirectory() as tmp:
        exercise(Path(tmp))
