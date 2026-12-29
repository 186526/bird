# Filter compiler plugins for BIRD 2

## Build and run

From the top of a BIRD source checkout, with LLVM headers, llvm-config,
ld.lld, pthreads and the normal BIRD build dependencies installed, run

```sh
autoreconf
./configure --prefix=/usr --sysconfdir=/etc --localstatedir=/var
make -j4
export BIRD_FC_DIR="$PWD/obj/plugins"
export BIRD_FC_CACHE="$(mktemp -d)"
make test
```

Use absolute paths. For an installed daemon the defaults are
`$libdir/bird/filters` and `$localstatedir/cache/bird/fc`. The plugin directory
and its parent directories must be controlled by the administrator. The
daemon account must own its cache directory. Group or world writable cache
directories, symlinks and writable cache entries are rejected. Keep the
parent directories private as well. A plugin executes native code with the
daemon's privileges. Only install trusted plugins.

The default configuration selects asynchronous LLVM compilation with the
O3 pass pipeline and aggressive machine code generation. Use the following
global statements for O2 with default machine code generation. Changing the
optimization level selects a separate cache entry.

```bird
filter compiler "llvm-aot" options "opt-level=2";
filter compiler mode async;
```

Use `mode sync` to wait for compilation, or `mode off` to disable plugins.
The IR interpreter remains available with plugins off. Use
`filter compiler "dummy";` to exercise the reference interpreter through
the plugin ABI. Check `birdc show memory` for loads, cache hits, misses,
failures, skipped filters, scalar calls, batches, continuations and compiler
child process accounting. A batch counts as one invocation. These counters
belong to the active configuration. Temporary CLI queries that own a
separate compiler instance are excluded.

## Implement a backend

The public header is [filter/compiler_plugin.h](../filter/compiler_plugin.h).
Build the reference backend without linking daemon objects.

```sh
cc -I. -fPIC -shared -Wl,-z,defs -o "$BIRD_FC_DIR/dummy.so" plugins/filter-dummy/plugin.c
```

* Export the constant descriptor `bird_fc_plugin_v1`. Match the plugin name
  to the file stem. Set the ABI version, structure size, capability flags,
  and backend version. Change the backend version when generated code or
  its private calling convention changes.
* Check the host ABI version and structure sizes before using any callbacks.
  Return a per-configuration instance from `init`. Copy retained options.
  Compilation and loading may run concurrently with evaluation. Never
  borrow the routing daemon's pools or save route pointers in the instance.
* The host lends `compile` a snapshot of the instruction array and name for
  the duration of the call. For an in-memory backend the output path is
  null. Return a compiled descriptor through the output parameter. For
  `BIRD_FC_CAP_AOT`, write the object to the supplied temporary path and
  implement `load` to return the descriptor after publication. Both
  callbacks return zero on success.
* Initialize the descriptor's size, private pointer, `eval_one`, optional
  `eval_batch` and `release`. Pair calls to `alloc_exec_meta` with
  `free_exec_meta`. Free the descriptor and its code in `release`. The
  host keeps the module loaded until all configurations and outstanding
  jobs that use it have released their references.

Each instruction writes its own numbered slot. The IR has up to 64 slots
and only forward branches. Arithmetic wraps at 32 bits. Pass opaque
`FC_READ` IDs to the host's read and prefetch helpers. Return `FC_RETURN`
immediates unchanged. On `FC_STEP`, call `fallback_step` with the supplied
program counter and return the resulting verdict. The host emits a
continuation only at an empty stack boundary. Restarting after a write
or a log statement could duplicate effects.

Within one filter compilation, equal scalar keys of the same type share a
match slot. Sets and path masks share slots only for the same object.
The host discards reusable read results after edits and at branch joins.
Only slot numbers enter the code cache. A reload supplies the current keys.

The current lowering handles scalar arithmetic and comparisons, selected
route fields, prefix sets, AS path length and endpoints. Small calls with
integer or boolean arguments and locals can be expanded up to eight levels
deep within the slot budget. Recursion and unsupported expressions retain
the interpreter path. Integer guards share a result slot. A logging guard
can resume at the last empty-stack checkpoint on the taken path.

Conditional and top-level BGP path, community and integer edits use ordered
host calls. The path edit `bgp_path.prepend(bgp_path.first)` reads the
current path, including earlier edits. A missing first ASN yields zero.
The lowering requires both reads and the target to denote the same path.
Use `python3 -B test/protocol_edits.py` to check the interpreter boundary.
A large community can contain a value selected by integer case
arms from the current configuration. Repeated wildcard intervals in pair
sets keep the original case targets. The host accepts
`bgp_path.first` plus or minus a constant, including
`100 + (bgp_path.first - 65000)`, with unsigned 32-bit arithmetic.
A helper call can write a route, so plugins must preserve call order and
must not drop unused reads. Filters containing edits run one route at a time.
Unsupported expressions stay in
the interpreter. The original filter lines remain available for configuration
comparison, source locations and interpreter execution.

Batch evaluation receives opaque context pointers in route order, an
element count of at most 16 and an output array. Return the number of
completed leading entries and leave remaining contexts untouched. The
LLVM backend generates a prefetch loop followed by an evaluation loop in
route order. Empty batches return without accessing the context array.
For a clean build, add `-DBIRD_FC_HOST_PREFETCH` to the compiler command
to combine requests for the same attribute list on the host, or
`-DBIRD_FC_NO_PREFETCH` to omit the plugin prefetch loop entirely.
Both single-loop builds have a separate code cache version from the
two-loop build. `BIRD_FC_NO_BATCH=1` forces scalar evaluation.
BIRD uses batches on eligible BGP updates, BGP import and export reloads
and route queries. Only independent filters with complete verdicts are
eligible. While an asynchronous build is pending, the host can evaluate
these batches in optimized IR and counts their instructions separately.
Deferred policies still activate on first scalar use. Damping, route limits and multiple import paths restrict reload
batching. The routing thread commits results in input order before
releasing temporary storage.

## Compilation and cache lifetime

With workers and optimized IR enabled, the default asynchronous LLVM
backend defers cache lookup and compilation when more than 64 filters
lower to IR in a configuration. A filter's first evaluation schedules it
once. The IR handles traffic until native code is ready. Unused filters
therefore have no cache hits, misses or compiler diagnostics. Explicit
`filter compiler "llvm-aot";` selection keeps eager preparation even for
large configurations. Synchronous compilation also remains eager.
Run `python3 -B test/deferred_compile.py` to verify this behavior.

The host looks up cached objects when preparing a filter. The key
includes the normalized instructions, filter name, plugin and ABI versions,
options, build and target information. Scalar immediates and probe selectors
are part of the instructions. Changing them invalidates the compiled code.
Helper IDs select prefix sets, ASN sets, path masks, case tables, ROA checks
and edits from the active configuration. Replacing those values with the
same instruction stream reuses code, including on undo. The host still
compares the complete filters when deciding which routes to refresh.
A backend specializing on helper payloads would need a new ABI and cache
key. Run `python3 -B test/constant_reload.py` to check both paths.
The LLVM plugin runs `bird-llvm-compile` to generate position-independent
code with the LLVM C API and uses LLD to link a shared object. An appended
SHA-256 checksum detects corruption and object mix-ups. It does not
authenticate untrusted code. Publication uses an atomic rename. Cache
eviction uses last access recorded in the file modification time with a
256 MiB limit on published entries.

On a miss, two workers share a queue limited to 64 jobs and 16 MiB of
submitted data. The main loop installs results only while their owner
is active and the 30-second deadline has not expired. Loading failures,
queue saturation and missed deadlines leave the interpreter active.
The event loop releases discarded results. Shutdown joins the workers
before unloading plugin libraries.

## Validation and porting

Run the local checks from the build root. The last three commands require
a sibling checkout of BIRD2-Rust at 7ea0dfcf. The reload tests require
Linux user and network namespaces.

```sh
python3 -B test/compiler.py --reloads 100
python3 -B test/inline_args.py
python3 -B test/log_guard.py
python3 -B test/condition_edits.py
python3 -B test/case_community.py
python3 -B test/pair_runs.py
python3 -B test/constant_reload.py --rounds 100
python3 -B test/probes.py
python3 -B test/match_slots.py
python3 -B test/protocol_edits.py
python3 -B test/cli_scheduling.py
python3 -B test/next_hop_filtered.py
python3 -B test/damping_limits.py
python3 -B test/perf/test_mappers.py
python3 -B test/reload_batch.py --plugin dummy
python3 -B test/reload_batch.py --plugin llvm-aot
```

For the benchmark tools, set REF to an unmodified BIRD 2.20.1 executable,
COMPAT to a build made with `--disable-bgp-reordering`, and OUT to a fresh
results directory. Keep the same CPU affinity across runs.

```sh
python3 -B test/perf/test_differential.py
python3 -B test/perf/differential.py --ref "$REF" --new "$COMPAT" --suite ip4 ip6 --routes 5000 --mode strict --out "$OUT/strict"
python3 -B test/perf/differential.py --ref "$REF" --new "$PWD/bird" --suite ip4 ip6 --routes 5000 --mode optimized --out "$OUT/optimized"
python3 -B test/perf/measure.py --ref "$REF" --new "$PWD/bird" --rust ../BIRD2-Rust/target/release/bird --bird3 ../bird3/bird --out "$OUT/filters" --repeat 3 --select filters
python3 -B test/perf/flamegraph.py --ref "$REF" --new "$PWD/bird" --out "$OUT/profile" --phase 2 -- --routes 50000 --rounds 15 "AS sets"
```

The profiler uses the suite's PERF_RECORD hook and Linux perf. Each worker
produces a separate user-space DWARF recording. The SVG files show the
sampled stacks for one phase. Profiled runs are excluded from timing
comparisons.

Strict replay compares UPDATE bytes. Optimized replay compares decoded
events. Both check route snapshots. Keep the raw output and inspect
`summary.json` for failures and missing samples before using `phases.csv`.

The build switches are `--disable-fast-helpers`, `--disable-memory-optimizations`,
`--disable-filter-ir-opt`, `--disable-filter-compiler`, `--disable-llvm-aot`,
`--disable-filter-batch`, `--disable-bgp-optimizations`, `--disable-bgp-reordering`,
`--disable-cli-scheduling`, `--disable-aux-workers` and `--disable-damping`.
Disabling the host disables LLVM and batching. Disabling workers makes
compilation synchronous. Disabling damping rejects attempts to enable it.

When porting the host, adapt configuration destruction, event-loop wakeups,
the filter stack continuation and route read helpers together. Preserve
the distinction between a borrowed batch and a retained query configuration.
For a multithreaded routing core provide per-thread accounting and synchronize
publication and retirement of compiled code before sharing configurations.
For damping, port channel lifetime hooks and route eligibility checks across
all consumers together. Pipe applies the import filter on the opposite
channel's export path. Keep that direction and the source/path identity
when testing flap history across a reload.
