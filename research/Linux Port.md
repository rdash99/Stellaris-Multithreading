# Linux port: proposal

A proposal to support the native Linux build of Stellaris, written as groundwork for an issue (CONTRIBUTING.md asks for
an issue before code beyond a port). Nothing here has run in the game: the person preparing it can't play, so every
claim below comes from reading the binaries, the repository and the project's own records.

## The build

| | |
|---|---|
| Label | Corona Borealis v4.6.2 (9281), Steam, Linux 64-bit (native, not Proton) |
| Executable | `stellaris`, SHA-256 `b9ff7e827915ac048ed02a2837980c1b04df959a773563e71fbf9c564688efb1` |
| Proposed build id | `4_6_2_b9ff7e82` |
| Steam | BuildID 27144646, depot 281994 manifest 664487642436642968 (281991 is shared with Windows) |
| Compiler | clang 14 with libstdc++ (GCC 11.4 runtime), x86-64 SysV, PIE, stripped |

The Windows executable of the same patch is depot 281992 manifest 4802867264419367976 (`acacab22…710f38`, the
reviewed `4_6_2_acacab22`). Every Steam depot of every Stellaris version since 2.1.3 that Steam lists for app 281990
is in [Linux depots](#linux-depots) below.

## The short answer

A Linux build is not a port in this project's sense. A port carries a reviewed MSVC build to the next MSVC build, and
self-location matches masked MSVC bytes. The Linux executable is a different compile of the same source: different
compiler, standard library, C++ ABI, calling convention and TLS model. No address, byte hash, register choice, stack
slot or inlining decision carries over. What does carry over is the source-level logic: strings, define names,
constants, the engine's own containers, and most class layouts outside `std` members.

So a Linux build needs two things the project doesn't have:

1. A platform layer for the DLL (loader, hooking, code patching, faults, threads, unwinding, files) and an ELF backend
   for the tools.
2. Each feature found again from its source-level anchors, the way it was first found on 4.4.6/4.6.0, then proven on
   clang's code.

That is closer to the original reverse-engineering than to a port. The good news is that most features have anchors
that survive a change of compiler, and the cheapest features are among the ones that pay the most.

## What the Linux binary gives us

From `tools/linux_survey.py`, which reads the executable through `tools/elf_image.py`. Both are on this branch, and its
output is private (`research/private/4_6_2_b9ff7e82/`). Only counts, addresses and sizes are given here.

- **Function bounds survive stripping.** `.eh_frame_hdr` and `.eh_frame` give 147,531 FDEs (4.6.2 Windows: 142,477
  unwind ranges), covering 49.3 of the 50.5 MB of `.text`. That is the ELF counterpart of `.pdata` for `build_map.py`,
  `self_locate.py` and every `routine_of`. The whole of `.text` decodes: 12.08 million instructions, 663,115 direct calls.
- **Itanium RTTI is complete.** There are 17,531 typeinfos and 23,099 vtables over 15,036 classes, found through
  `R_X86_64_RELATIVE` and the imported `__cxxabiv1` typeinfo vtables. Every engine class the manifests name that is
  polymorphic is there with exactly one primary vtable: `CCountry` (13 slots), `CFleet` (27), `CShip` (89), `CPlanet`
  (102), `CCountryAI` (23), `CGameState` (8), `CInGameIdler` (41) and others. Vtables can be paired across builds and
  across platforms by class name, which is rule 2 of self-location.
- **Class sizes differ.** The engine's game objects live in paged pools: a page is `calloc(1, 1024 × stride)`, and each
  slot is `imul idx, stride` before the constructor runs. The survey proves 16 sizes from that code. The one with a
  Windows record: **`CCountry` is 0x3c38 on Linux against 0x3c88 on Windows (−0x50)**. Every field offset past the first
  `std` member whose size differs must be derived again, per class.

  | Class | Linux size | | Class | Linux size |
  |---|---|---|---|---|
  | `CCountry` | 0x3c38 | | `CGalacticObject` | 0x15d0 |
  | `CFleet` | 0x13a0 | | `CGameState` | 0xa18 |
  | `CShip` | 0x1358 | | `CCountryAI` | 0x620 |
  | `CPlanet` | 0xe48 | | `CInGameIdler` | 0x1108 |
  | `CColony` | 0x1250 | | `CFleetManagerView` | 0x2dd0 |
  | `CPopGroup` | 0x7c8 | | `CMegaStructure` | 0xc30 |
- **The comparator features don't apply.** Byte and string comparison go to libc through the PLT: `bcmp` 2,607 calls,
  `memcmp` 227, `strcmp` 1,614. There is no engine-owned comparator to replace (`byte_compare`, `string_equal`).
- **Threads are pthreads.** There is no TBB: 28 pthread imports, one `pthread_create` site, and
  `std::thread::hardware_concurrency` called twice.
- **The job system undersizes itself, as on Windows.** The spawn routine is the one that names `"Spawning %d worker
  threads"` (Linux `0x34fec50`, beside the `pdx_task.cpp` source path). Its core count (`0x3505c00`) is the larger of
  `hardware_concurrency() / 2` and a second count read from a system query, 4 when that is 0 or under 5; the default is
  that count less one, and an explicit `threads=` is raised to at least 4 and clamped to it. That is the 4.6.1 Windows
  rule in `tools/engine_task_threads.py`'s docstring, so `engine_task_threads`, the largest measured gain, applies on
  Linux too.
- **TLS is local-exec.** 1,642 immediate `fs:` offsets and no `__tls_get_addr`; the TLS segment is 0x105d9 bytes. The
  engine's thread block is at a fixed offset from the thread pointer, so `task_context` and `modifier_scratch` become an
  `fs:` read with a derived offset instead of `gs:[0x58]`.
- **Allocation:** `operator new` 11,956 call sites, `new[]` 7,577. With no CRT heap to hook, mimalloc is an `LD_PRELOAD`.

## The DLL: what is Windows-only

An audit of `src/`, `tests/` and the build scripts at `81018a5`:

- 51 of the top-level `src/*.{cpp,hpp}` files include `windows.h` (about 160 counting `tests/`).
- 80 MinHook detours (`src/extension.cpp`), 14 mid-hook users, 7 call-redirect users, 4 runtime x64 code emitters
  (`mid_hook.cpp`, `call_redirect.cpp`, `phase_clock_install.cpp`, `isqrt_exact.cpp`) and 6 `.S` relays, all Win64.
- 164 engine function-pointer typedefs, none with an explicit convention. That is right for Linux (the engine is SysV;
  `ms_abi` would be wrong), but their signatures were derived from MSVC's C++ ABI: MSVC returns a class from a member
  function through a hidden pointer after `this`, while Itanium returns a small trivially copyable class (the engine's
  8-byte fixed point) in `rax`. Each signature has to be read again from the Linux call sites.
- Win64 keeps `rdi`, `rsi` and `xmm6`–`xmm15` across calls; SysV doesn't. Every register contract that holds a value in
  those across an engine call (the prefetch relays, `ship_step_skip`, `strike_craft_speed`, `micro_prefetch`,
  `fleet_prefetch`) can't hold as written.
- Engine TLS is read through `gs:[0x58]`; Linux uses `fs:` with the static TLS block below the thread pointer.
- MSVC `std::string`, `std::function` and `SRWLOCK` layouts are read from engine memory in a handful of features.

| Area | Linux replacement | Size |
|---|---|---|
| Loader (`winmm.dll` proxy, injector, installer) | one `LD_PRELOAD` `.so`, started from an interposed `__libc_start_main`; Steam launch option | M |
| Code patching (`VirtualProtect`, thread suspension, `FlushInstructionCache`) | `mprotect`; a signal-based stop-the-world reading each thread's RIP from `ucontext` | M |
| Detours (MinHook) | keep MinHook's `hde64` and trampoline code, backed by the platform layer | M |
| Mid hooks and relays (`RtlAddFunctionTable`, `.seh`, shadow space) | SysV variants with `.cfi_*` and `__register_frame`; an ABI profile in the emitter | M–L |
| Faults (vectored handlers) | `sigaction` with chaining, `sigaltstack` | M |
| Unwinding (`RtlVirtualUnwind`, `.pdata`) | `.eh_frame` (`_Unwind_Backtrace` or a small FDE reader) | M |
| Image discovery and hashing (PE headers, BCrypt) | `dl_iterate_phdr`, `/proc/self/exe`, a small SHA-256 | S |
| Time, locks, files, paths | `clock_gettime`, `std::mutex`/pthread, `~/.local/share/Paradox Interactive/Stellaris` | S |
| Self-location (`.pdata`, `DIR64` relocations, MSVC RTTI) | `.eh_frame_hdr` ranges, `R_X86_64_RELATIVE`, Itanium typeinfo | M |
| Build and tests (`build.ps1`, `test.ps1`, llvm-mingw) | a CMake or shell build with the system clang; the fixture harness with `mmap` | M |

The recommended shape: a thin `src/platform/` interface with `platform_win.cpp` (today's code moved verbatim) and
`platform_linux.cpp`, so feature files include no OS headers; `#ifdef _WIN32` only in tiny hot-path headers (the engine
TLS read, the feature activity shard); one `.S` per ABI; and engine signatures moved into the generated per-build
adapter, so feature logic works in canonical values and a small shim per signature handles the ABI.

Estimate for the substrate alone (platform layer, loader, ABI work, build, ELF tools): about 6 to 10 weeks of one
developer's work, before any feature.

## The features

Each of the 82 stable features, classified by how its discovery and contract would carry over to clang's code:

- **A, re-key and go (9):** the logic and runtime facts carry over; discovery re-keys on strings, defines, constants or
  RTTI.
- **B, same method, re-derive (46):** offsets, registers or vtable slots must be derived again, but the tool's method
  holds.
- **C, effectively a new feature (22):** the contract is MSVC's register allocation, stack frame or instruction shape.
- **D, may not apply (5):** on Linux the thing it fixes is probably different or absent.

By effort: 28 small, 39 medium, 15 large.

The full table, one row per feature with its mechanism, anchors, runtime facts, dependencies and evidence, is
[Linux Feature Triage.md](Linux%20Feature%20Triage.md).

### What carries over and what doesn't

- **Carries over:** log and format strings, trigger and effect names, source-file path strings, define names,
  constants (the CCrudeRandom seeds, division magics such as `0x29f16b11c6d1e109`), the engine's own containers
  (`{T* data; …; int count}` and the 16-byte-slot object tables), and the order of fields Paradox declares.
- **Doesn't:** shape hashes, `REVIEWED_LINES`, `ORIGINAL` byte runs, registers, `[rbp+X]`/`[rsp+X]` slots, Win64 home
  slots, vtable slot numbers after the destructor (Itanium has two destructor entries where MSVC has one), and any field
  after a `std` member whose size differs.

### A first wave

Nine features that are cheap, independent of `weekly_ai` and of the mid-hook and offload machinery, have portable
anchors, and already have fixture tests that run extracted engine code:

1. `define_tuning` (A/S): define names; proves the ELF string scan and global discovery.
2. `mega_afford_cache` (A/S): the CCrudeRandom seeds; proves entry detours and SysV argument forwarding (7 arguments,
   one on the stack).
3. `flag_simd` (B/S): `'Invalid script flag at %s'`; a whole-routine replacement with one libstdc++ string offset and one
   Itanium vtable slot.
4. `resource_scale` (A/S): a self-contained kernel (checked since: clang inlined it at 133 sites, so it
   does not apply on Linux).
5. `numeric_resource_amount` (B/S): the magic `0x29f16b11c6d1e109`; proves the live code-patch path.
6. `tick_batch` (A/S): define-keyed, with a pure function.
7. `render_cap` (B/S): hooks the engine's own `RenderFrame`, not D3D, so it is graphics-API agnostic.
8. `fleet_parallel_grain` (B/S): `"UpdateShipParallel, created %d random values…"`, a 5-byte patch.
9. `engine_task_threads` (B/S): `"Spawning %d worker threads"`. The Linux job system uses the same undersized default
   (above), so the feature applies.

Items 7 to 9 are also the largest single measured gains (below), so the first wave shows real speed, not only plumbing.
A plain `LD_PRELOAD` of mimalloc is a zero-code A/B to run beside it. `mimalloc_heap`'s Windows mechanism (CRT heap
hooks) doesn't apply.

The second wave is the hub: `game_epoch`, `weekly_ai` and the multiplayer guard (33 stable features read `weekly_ai`'s
section), then the cheap features hanging off it.

### Effort against gain

From the project's own records and the prior-art notes quoted in them:

| Feature | Measured gain | Class |
|---|---|---|
| `engine_task_threads` | 420.7 → 348.4 ms/day (−17%), CPU 278% → 406% (runs H/I) | B/S |
| `render_cap` | −4.4% inside ticks, −9.9% more between ticks (stellaris-perf) | B/S |
| `strike_craft_speed` | 442.8 → 404.4 ms/day (−8.7%, runs D/G) | C/L |
| `fleet_parallel_grain` | −6.2% late game; −23% in a 16k-ship battle (stellaris-perf) | B/S |
| `mimalloc_heap` | −4.4% (stellaris-engine-fixes) | D (LD_PRELOAD) |
| `combat_skip_empty` | −4.0% (stellaris-engine-fixes) | B/M |
| `tick_batch` | −2.5% (stellaris-engine-fixes) | A/S |
| `mega_afford_cache` | −2.0% (stellaris-engine-fixes) | A/S |

No per-feature ablation of 1.0 is published, so this ranking is partial. Features with no measured gain on Windows
(`byte_compare`, `task_context`, `research_cadence`, `economic_batch`) can be left off a Linux stable set at no cost.

## Proton

The Windows build runs on Linux under Proton, and the existing release should load there with
`WINEDLLOVERRIDES="winmm=n,b" %command%` as the Steam launch option, with no code change. That would give Linux
players the mod today. It is untested: the DLL reads deep Windows internals that Wine may not reproduce exactly
(thread wait reasons and TEB/PEB offsets in `world_stop.cpp`, the vectored-handler list in `country_write_watch.cpp`,
Toolhelp thread lists). It needs one test launch by someone who can play, and is worth a line in the release readme
either way.

## Proposed plan

1. **Proton check** (no code): one launch with the override above; if `stellaris_mt_start.txt` reads `Start: ok`, say so
   in the readme.
2. **ELF tooling** (done on this branch): `tools/elf_image.py` and `tools/linux_survey.py` read the Linux executable the
   way `binary_query.Binary` reads the PE.
3. **Platform layer and loader**, with the Windows build unchanged byte for byte (`tests/test_reproducible_build.py`
   still passes).
4. **First wave**, one feature at a time, each with its tool re-keyed for ELF and its fixture test on extracted Linux
   code, and a Linux manifest `research/builds/4_6_2_b9ff7e82/manifest.json` whose `stable` list holds only what is
   proven.
5. **Self-location across Linux builds**, once two Linux builds have a stable set. The Linux depots of 4.6.1 (probably
   manifest 4738634513864673866) and the rollback branches are available for that.
6. **The hub and the second wave**, then the rest by gain.

The project's rule "all or nothing" holds unchanged: a Linux release would start exactly its own stable set or nothing.

## What is needed from the maintainer

- Whether a Linux build is wanted at all, and whether the platform layer may be split out as described.
- Whether a smaller first stable set on Linux is acceptable while the rest is ported.
- Someone who can launch the game on Linux for the in-game tests: the person preparing this can't.

## Linux depots

Steam app 281990 ships the Linux binaries in depot 281994, the Windows binaries in 281992, macOS in 281993, and the
shared game data in 281991. Steam's `app_info_print 281990` lists a rollback branch for many versions, each with its
manifests, so any of these can be fetched with `download_depot 281990 281994 <manifest>`. There are no branches for
4.6.0 or 4.6.1. The 4.6.1 Linux manifest below is the one Steam kept from the last update, and its download confirms
the version.

Downloaded and hashed so far (kept in `research/private/linux_depots/`, never committed):

| Version | Depot 281994 manifest | `stellaris` SHA-256 | Label |
|---|---|---|---|
| 4.6.2 | 664487642436642968 (public) | `b9ff7e827915ac048ed02a2837980c1b04df959a773563e71fbf9c564688efb1` | Corona Borealis v4.6.2 (9281) |
| 4.6.1 | 4738634513864673866 | `19b0864e458b725b7fda8e65acbae07a906e1e9784cc09f6ba28fefe07725159` | Corona Borealis v4.6.1 (25d2) |
| 4.5.4 | 3771694486279811948 (branch `4.5.4`) | `a34b6c817c70214462180498aef9be0276740b8600c8114229db6e52368e1068` | Cygnus v4.5.4 (1b4f) |
| 4.4.6 | 290069498413929006 (branch `4.4.6`) | none: the download was broken (96 MiB, mostly zeros, no ELF header); to be fetched again | branch `4.4.6` (no `launcher-settings.json` in this depot) |

The Windows 4.6.2 executable (depot 281992 manifest 4802867264419367976) was downloaded the same way and hashes to
`acacab22…710f38`, the reviewed build, so the two compiles of one patch can be read side by side.

Other branches with Linux manifests in depot 281994:

| Branch | Linux manifest | Windows manifest (281992) |
|---|---|---|
| 4.5.2 | 1994331557761953329 | 6386617484935918367 |
| 4.4.5 | 2360061297753618726 | 1501350230229039075 |
| 4.4.4 | 8187786873161122328 | 7979309772985275772 |
| 4.4.3 | 5613387940763835736 | 6304777437384912839 |
| 4.4.1 | 2878732758080836567 | 829294590374068105 |
| 4.3.7 | 4839839744135560766 | 5736041380204572205 |
| 4.2.4 | 1585104981201181737 | 1273570171647170085 |
| 4.1.7 | 6508332358722703586 | 2601180161988138775 |
| 4.0.23 | 2819030540097976466 | 3292962991384454432 |

The open beta (`stellaris_test`, manifest 4018341530109816266) won't download without opting the account into that
branch.
