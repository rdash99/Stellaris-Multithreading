# Linux (native Steam build): work in progress

This is the native Linux port. It is not a release. Nothing here has run inside the game yet, and no Linux build has a
stable feature set, so a normal launch with the library does nothing but write its start report. The plan and the
per-feature triage are in [research/Linux Port.md](../research/Linux%20Port.md) and
[research/Linux Feature Triage.md](../research/Linux%20Feature%20Triage.md).

Supported executable so far: Stellaris 4.6.2 (Corona Borealis, checksum 9281), Steam, native Linux, `stellaris`
SHA-256 `b9ff7e82…688efb1`, build id `4_6_2_b9ff7e82`.

## Features ported so far

| Feature | Proven by | Linux test | Open before a stable set |
|---|---|---|---|
| `engine_task_threads` | `tools/engine_task_threads_elf.py` | the engine's own spawn and resize over a model pool | an in-game run |
| `define_tuning` | `tools/define_tuning_elf.py` | the engine's own registration thunks, readers and converters | an in-game run |
| `render_cap` | `tools/render_cap_elf.py` | the engine's own RenderFrame behind the detour | an in-game run, and a look at whether a dropped frame also skips the GL present (the swap is reached through virtual calls that static reading can't follow; if it isn't skipped, a dropped frame could show a stale image) |
| `flag_simd` | `tools/flag_simd_elf.py` | the engine's own evaluator against the replacement, 400,000 random cases | an in-game run, and flag counts from a real game: it is faster only above roughly 9 to 16 flags and about 2 ns slower per call below that |
| `numeric_resource_amount` | `tools/numeric_resource_amount_elf.py` | the engine's own AddResource, before and after the patch, 20,082 amounts | an in-game run |
| `fleet_parallel_grain` | `tools/fleet_parallel_grain_elf.py` | the engine's own range constructor and task body, before and after the patch | an in-game run, and a timing: the gain on Linux is assumed from Windows, not measured |
| `mega_afford_cache` | `tools/mega_afford_cache_elf.py` | the engine's own megastructure search and affordability check, 608 searches | an in-game run |
| `tick_batch` | `tools/tick_batch_elf.py` | the engine's own tick check, 30 days at every speed | an in-game run |

Looked at and left off: `resource_scale`. clang inlined the scaler at 133 sites and left no routine to replace
(`tools/resource_scale_elf.py`).

## Single-player only

The start checks the engine's own multiplayer test before it changes anything, and refuses a build without one. The
library loads at the main menu, where every game reads single-player, so a watcher then reads the same flag ten times
a second. When a multiplayer session opens it removes every hook, restores the defines and puts every patched byte
back, and the features stay off until the game is restarted. `start_image_test` does this on the real executable's
image and compares all of its code with what was there before.

## How it loads

On Windows a `winmm.dll` proxy beside the game loads `stellaris_mt.dll`. On Linux there is one file,
`libstellaris_mt.so`, loaded with `LD_PRELOAD`. Its constructor runs before the game's own static initialisers, and:

1. does nothing unless the process is the game itself (`/proc/self/exe` is named `stellaris`), so the Steam launch
   wrapper and the crash reporter are left alone;
2. hashes the executable and looks the hash up in the Linux build list (`src/adapters/build_adapters_linux.generated.hpp`,
   generated from `research/builds/*/manifest.json` whose executable `format` is `elf`);
3. checks every routine a requested feature touches against its reviewed SHA-256;
4. installs every hook, or none;
5. writes `stellaris_mt_start.txt` and appends to `stellaris_mt.log`, both beside the library.

The library links libstdc++ and libgcc statically, exports nothing, and needs no glibc newer than the game's own (2.35).
`tools/build_linux.sh` checks both.

## Building

```bash
tools/build_linux.sh
```

The script builds `build/linux/libstellaris_mt.so` with the system `g++`, then builds and runs every test in
`tests/linux/`. The tests never start the game. A test that needs the game's executable or a fixture extracted from it
(`research/private/4_6_2_b9ff7e82/`) is skipped when the file isn't there. Set `SMT_LINUX_GAME` to the game's
`stellaris` if your Steam library is elsewhere.

## Trying it (testers only)

Copy `libstellaris_mt.so` into the game folder and set the game's Steam launch options to:

```
LD_PRELOAD="$LD_PRELOAD:./libstellaris_mt.so" STELLARIS_MT_FEATURES=engine_task_threads,define_tuning,render_cap %command%
```

`STELLARIS_MT_FEATURES` names the features to start, separated by commas, and replaces the stable set. A feature the
Linux build doesn't have yet refuses the whole start, and the start report says which. Without the variable the library
starts the build's stable set, which is empty for now.

Afterwards, `stellaris_mt_start.txt` beside the library should read `Start:    ok`, and `stellaris_mt.log` should have
a line like `engine_task_threads: the engine's normal task group grew from 7 to 15 workers`.

Untested and worth checking on a first launch:

- Steam may run the game inside the Steam Linux Runtime container. A relative path or a path under `/run/media` may not
  be visible there. If the start report is missing, try an absolute path in a folder the container sees, such as the
  game folder.
- Steam's own overlay is in `LD_PRELOAD` too; the launch option above keeps it.
