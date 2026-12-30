#!/bin/bash
# Run each scenario in a new Debian container with an updated APT index.
set -euo pipefail
if [[ ${BIRD_DEB_TEST_CONTAINER:-} != 1 || $EUID != 0 || -d /run/systemd/system ]]; then
    echo "Run only as root in a disposable test container with BIRD_DEB_TEST_CONTAINER=1" >&2
    exit 2
fi
if [[ $# != 2 || $1 != /* || ! -f $1 || ( $2 != fresh && $2 != upgrade ) ]]; then
    echo "Usage: $0 /absolute/path/bird2.deb fresh|upgrade" >&2
    exit 2
fi

package=$1
scenario=$2
export DEBIAN_FRONTEND=noninteractive
config=/etc/bird/bird.conf
cache=/var/cache/bird/fc
policy=/usr/sbin/policy-rc.d
temporary_policy=no
work=$(mktemp -d)
socket=$work/bird.ctl
daemon=

cleanup() {
    if [[ -n $daemon ]] && kill -0 "$daemon" 2>/dev/null; then
        kill -TERM "$daemon"
        wait "$daemon" || echo "Stopped test daemon" >&2
    fi
    if [[ $temporary_policy == yes ]]; then
        rm -- "$policy"
    fi
    rm -rf -- "$work"
}
trap cleanup EXIT
trap 'echo "Package test failed at line $LINENO ($scenario)" >&2' ERR

# Do not let maintainer scripts start a second daemon with a kernel protocol.
if [[ ! -e $policy ]]; then
    printf '#!/bin/sh\nexit 101\n' > "$policy"
    temporary_policy=yes
    chmod 755 "$policy"
fi
policy_status=0
"$policy" bird start || policy_status=$?
[[ $policy_status == 101 ]]

install_package() {
    timeout 300 apt-get install -y --no-install-recommends "$1"
}

installed_version() {
    dpkg-query -W -f='${Version}' bird2
}

[[ $(dpkg-deb -f "$package" Package) == bird2 ]]
version=$(dpkg-deb -f "$package" Version)
if [[ $scenario == upgrade ]]; then
    install_package bird2
    dpkg --compare-versions "$(installed_version)" lt "$version"
    printf 'router id 192.0.2.17;\nprotocol device {}\n' > "$work/existing.conf"
    install -m 0644 "$work/existing.conf" "$config"
fi

install_package "$package"
[[ $(installed_version) == "$version" ]]
if [[ $scenario == upgrade ]]; then
    cmp "$work/existing.conf" "$config"
else
    # Debian ships an example and leaves the live configuration to the operator.
    example=/usr/share/doc/bird2/examples/bird.conf
    timeout 10 bird -p -c "$example"
    install -m 0644 "$example" "$config"
fi
timeout 10 bird -p
timeout 10 ld.lld --version
plugins=(/usr/lib/*/bird/filters)
[[ ${#plugins[@]} == 1 && -f ${plugins[0]}/llvm-aot.so ]]
[[ -x ${plugins[0]}/bird-llvm-compile && ! -e ${plugins[0]}/dummy.so ]]
[[ $(stat -c '%U:%G:%a' "$cache") == bird:bird:700 ]]

cat > "$work/test.conf" <<'EOF'
log stderr all;
router id 192.0.2.1;
filter package_filter { if net.len = 24 then accept; reject; }
protocol device {}
protocol static {
    ipv4;
    route 192.0.2.0/24 blackhole;
    route 198.51.100.0/25 blackhole;
}
EOF
chmod 644 "$work/test.conf"
chown bird:bird "$work"

query() {
    timeout 5 birdc -s "$socket" "$1"
}

check_filter() {
    local hits=$1 memory="" routes
    timeout -k 5 60 setpriv --reuid=bird --regid=bird --clear-groups \
        env -i PATH=/usr/sbin:/usr/bin bird -f -c "$work/test.conf" \
        -s "$socket" -P "$work/bird.pid" &
    daemon=$!

    local deadline=$((SECONDS + 35))
    while (( SECONDS < deadline )); do
        kill -0 "$daemon"
        if [[ -S $socket ]]; then
            memory=$(query "show memory")
            [[ $memory == *"loaded 1,"* ]] && break
        fi
        sleep 0.1
    done
    echo "$memory"
    grep -Fq "Filter compiler: llvm-aot, loaded 1, hits $hits, misses $((1 - hits)), failed 0" <<< "$memory"
    routes=$(query "show route table master4")
    [[ $routes == *192.0.2.0/24* && $routes == *198.51.100.0/25* ]]
    routes=$(query "show route table master4 filter package_filter")
    [[ $routes == *192.0.2.0/24* && $routes != *198.51.100.0/25* ]]
    memory=$(query "show memory")
    grep -E 'Filter calls: ([1-9][0-9]*, batches [0-9]+|0, batches [1-9][0-9]*), fallbacks 0,' <<< "$memory"
    timeout 5 birdcl -s "$socket" down
    wait "$daemon"
    daemon=
}

check_filter 0
check_filter 1
echo "bird2 $version $scenario passed with LLVM compilation and a warm cache hit"
