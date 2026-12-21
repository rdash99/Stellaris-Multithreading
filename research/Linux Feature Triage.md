# Linux feature triage

The 82 features of the 4.6.2 stable set (`stable.features` in `research/builds/4_6_2_acacab22/manifest.json`), judged
for a native Linux build: clang 14, libstdc++, SysV, Itanium RTTI, no symbols. The judgements come from each feature's
tool docstring, its source, the manifest sections, the dependency tables (`FEATURE_SECTIONS` in
`tools/port_new_build.py`; `NEEDS`, `FEATURE_NEEDS`, `SECTION_OWNERS` and `SECTION_NEEDS` in
`tools/generate_build_adapters.py`) and the research notes. "(inf.)" marks an inference about the Linux code that hasn't
been checked against the binary yet. The proposal is [Linux Port.md](Linux%20Port.md).

Classes:

- **A:** re-key and go. Discovery re-keys on strings, defines, constants or RTTI.
- **B:** re-derive offsets, registers or slots; the method holds.
- **C:** effectively a new feature. The contract is MSVC codegen.
- **D:** may not apply on Linux.

| Feature | Mechanism | Discovery keys on | Runtime engine facts | Class | Effort | Depends on | Note |
|---|---|---|---|---|---|---|---|
| byte_compare | Whole-routine replacement | Byte shape of the statically linked MSVC CRT `memcmp` | None | D | S | routines.byte_compare | Linux calls libc `bcmp`/`memcmp` through the PLT (survey: 2,834 sites). Microbench geomean on Windows 0.94 (`Features 1-64 Review.md` §1) |
| string_equal | Whole-routine replacement | Length compare, then a call to the comparator | MSVC `std::string` (SSO +16, size +32, cap +40) | D | S | byte_compare | libstdc++ string; equality is likely inline size check + `bcmp` (inf.) |
| economic_batch | Replacement of one parallel-for kernel | One `SPdxParallelFor` instantiation, byte shape | MSVC `_Func_impl` callable +8 | B | M | routines.economic_container_pass | Default chunk keeps the engine's grain, so it gains nothing; low priority |
| task_context | Entry detour with a fast path | Getter using `gs:[0x58]` | TLS flags +0x10668, pointer +0x10670 | B | M | routines.task_context_getter | Measured gain about zero (`Features 1-64 Review.md` §8); TLS becomes local-exec `fs:` |
| modifier_scratch | Entry detour answering per-thread hits | 548-byte getter using `gs:[0x58]` | TLS +0x10414/+0x10420, 16-byte entries | B | M | routines.modifier_scratch_getter | Needs a call-graph anchor and `fs:` offsets |
| resource_scale | Whole-routine replacement (pure kernel) | Self-contained 297-byte fixed-point scaler; call graph from the economic callback | Descriptor +0 elements, +12 count | A | S | routines.resource_scale | Checked: clang inlined it at 133 sites and left no routine, so it does not apply (class D in effect) |
| define_tuning | Define CAS plus define-reader detours | Defines by name; MSVC registration thunk (`defines_map.py`) | Three define globals | A | S | defines | Names carry over; the thunk scanner must be rewritten for clang |
| fleet_parallel_grain | Code patch (5 NOPs over the chunk clamp) | "UpdateShipParallel, created %d random values…", the clamp after 0x55555556 | None | B | S | code_patches; MP guard | Anchor carries over; the clamp's encoding must be found again |
| combat_no_copy | Code patch skipping a deep copy | MSVC prologue bytes and stack slots | rbx+0x10; r14d bit 0 | C | M | code_patches; MP guard | MSVC register and frame allocation |
| ai_war_distance | Code patch (multiply d−DIST) | MSVC bytes checked against the `NAI::WAR_DECLARATION_MALUS_*` globals | Three define globals | B | S | code_patches; defines | Re-key on the define globals; rebuild the replacement for clang's registers |
| ai_survey_monthly | Code patch (`jne` → NOP) | Exact MSVC bytes, `%12` via 0xAAAAAAAB | Country AI +0x5c | B | S | code_patches | Find through the `%12` magic near the AI monthly update (inf.) |
| render_cap | Entry detours on RenderFrame and the micro update | Inlined render-if-due pattern at 35 sites; UpdateShipParallel string | QPC clock | B | S | render_cap | Hooks the engine's RenderFrame, not D3D; QPC becomes `clock_gettime` |
| save_fast_writer | Entry detours on 5 writer routines | Reviewed routines, escape strings, vtable-slot identity | File vtable 0x30/0x48/0x80; blob +8/+0x10/+0x14; MSVC string | B | M | save_writer | libstdc++ string; Itanium slots |
| save_fast_format | Detours on the engine's sprintf thunks | Thunks into UCRT `__stdio_common_vsprintf` | UCRT options; Win64 va_list | D | M | save_format | glibc `snprintf` through the PLT, SysV va_list (inf.); the start-up self-check ports |
| save_split | Mid hooks at each section call, worker pool, splice | `save_sections.py`: gamestate writer virtual, section key strings | Slot-1 Write; clone sizes 0xa0/0x18/0x20 | B | L | save_sections; save_fast_writer; mid_hook; MP guard | About 70 sites' register moves to derive again |
| mimalloc_heap | Allocator swap (CRT `_*_base` hooks) plus two race fixes | CRT heap handle; "Scripted Trigger %s is invalid at %s", "Invalid modifier %s at %s" | Instance cache, link registry | D | M | mimalloc_heap | `LD_PRELOAD` mimalloc instead; the race fixes only if it pays |
| numeric_resource_amount | Code patch (`cdqe` → NOP) | Magic 0x29f16b11c6d1e109, `imul …,100000` | None | B | S | numeric_fixes | A correctness fix, not a speed-up |
| engine_task_threads | Detour on the job-system spawn | "Spawning %d worker threads"; `Threading.TaskThreadCount` | Pool +0x6c8 count, slot arrays | B | S | engine_task_threads | Checked: the Linux spawn routine (`0x34fec50`) uses the same core-count rule as Windows, so it applies |
| pass_grain | Detours on the range split and task wait | Pinned split/wait shapes; 75 call sites classified | Descriptor +0xc..+0x1c; pool +0x6c8 | C | L | pass_grain; engine_task_threads; weekly_ai | Site allowlist is MSVC-shaped |
| offload_lean | Framework policy | None | None | A | S | offload/parallel_pool | Ports with the framework |
| asset_read_ahead | Entry detour plus background read-ahead | "Failed to load texture larger than MAX_TEXTURE_SIZE"; open/read/close shapes | File entry path (MSVC string) | B | M | asset_read_ahead | 5th argument in a register under SysV; POSIX `readahead` possible (inf.) |
| fixed_sine | Code patch (body rewritten) | Exact 464-byte hash, PE unwind, product pairs | Registers and flags at return | C | M | fixed_sine | Check the Linux sine first; clang may already strength-reduce it (inf.) |
| isqrt_exact | Jump to per-site thunk | Every inlined Newton loop by exact MSVC shape; 62 sites | Registers and flags | C | L | isqrt_exact | Every site found again in clang output |
| map_end_guard | Detour on the parallel merge task | MSVC shapes in merge and insert/grow | Robin Hood table layout | B | M | map_end_guard | Seen under mimalloc's reuse; may be unneeded without it (inf.) |
| weekly_ai | Detour on the AI planner (cadence gate) | Country-AI vtable slot 8 → planner; counter blocks; `is_ai`, `is_at_war` | Game state, CDate, country fields, counter slots | B | M | MP guard; game_epoch | The hub: 33 stable features read its section. Slots shift under Itanium |
| weekly_jobs | Detour on the daily job pass | Call graph from the daily update | Manager +0x8/+0x14; colony registry; dirty bit | B | M | weekly_ai | Reimplements the engine's host resolver |
| research_cadence | Detour on the research modifier | Call chain to the country daily update | Status, research day | D | S | weekly_ai; game_epoch | Does no work on 4.6.x: the engine already computes research monthly |
| ai_unmet_monthly | Cadence rule inside weekly_ai | `has_communications` → evaluator → `shr eax,B; and al,1` | relation_flags, bit 3 | B | S | weekly_ai | Return convention changes (inf.) |
| pulse_spread | Detours on the on_action runner and the daily callee | Pulse-site patterns; 14 pulse names; `country.cpp` + line | on_action slots; scope vtable, size 0x170 | B | L | weekly_ai; engine_caller | Strings and the line are portable anchors |
| war_front_cadence | Predicate plugged into weekly_ai | None of its own | Fleet and system registries, war count | B | M | weekly_ai; ship_daily; logistics_class_cache | Pure logic; cost is in its prerequisites |
| ai_decisions_weekly | Detour on the decision planner | "decision." + ".ai_weight"; country vtable | minister_ai +8, slots 0x30/0x38 | A | S | weekly_ai | Replace the MSVC vtable proof with typeinfo `8CCountry` |
| ai_weight_cache | Detours on weight_factor and the AI update window | `meantimetohappen.cpp`; scope vtable store | Weight and scope offsets | B | M | weekly_ai | Its window gates rule_cache, scripted_trigger_cache, mega_scores |
| rule_cache | Detour on the game-rule evaluator | `game_rules.cpp`; `CGameRules::<rule>.Evaluate` | rule_trigger +8; slot 0x10 | B | S | ai_weight_cache | Verify-only tool |
| scripted_trigger_cache | Detour on a routine reached through a vtable | "[%s]: Error in scripted trigger, cannot find: %s" → vtables | Instance offset; vtables | B | M | ai_weight_cache | Slots 3 and 12 shift under Itanium |
| ai_threat_day_cache | Detour on the system threat sum | "hostile_military_power who" → call | System id; 9 caller return addresses | B | M | weekly_ai; game_epoch; engine_caller | Signature changes under SysV (inf.) |
| ai_colony_ships | Mid hook rewriting rax | Masked MSVC pattern, order id 0x2d15 | Ships 0x32c; fleet id 0x30 | C | M | weekly_ai; game_epoch; mid_hook | An MSVC tail-merge artifact |
| ai_construction_ships | Detour plus 2 mid hooks on define loads | Masked patterns; `NAI::CONSTRUCTION_SHIP_DISTANCE_PENALTY` | Define global | B | M | weekly_ai; game_epoch; defines | Define anchor carries over |
| ai_boss_threat_floor | Mid hook | Masked pattern; `NAI::BOSS_MILITARY_POWER` | Cached power, boss flags | B | S | weekly_ai; mid_hook | Small handler; registers to derive |
| ai_opportunist_wars | 15-byte mid hook | Masked pattern; about 15 offsets parsed from instructions | War DB, sides, power, personality | C | L | weekly_ai; mid_hook | Register and join contract is MSVC codegen |
| ai_war_plan_check | Detour plus mid hook | Masked patterns; `declare_war`; action vtable | Action type, AI flags | B | L | weekly_ai; mid_hook | MSVC deleting destructor; Itanium slots differ |
| ai_build_plan_keep | Detour plus mid hook replacing a call | Masked patterns | Strategy, plan; frame slot | B | M | weekly_ai; mid_hook | Stack slot to derive |
| ai_build_plan_skip | Mid hook on a 6-byte `je` | Same walk pattern | Continuations | B | S | ai_build_plan_keep; mid_hook | Needs a clang continue point (inf.) |
| mega_afford_cache | Detours on CanAfford and FindBestPosition | `mov r8d,100000`; CCrudeRandom seeds 0x4ad685b3/0x5ea6ba9f | Arguments only (7 forwarded) | A | S | none | 7th argument on the stack under SysV |
| mega_scores | Mid-hook fork, call redirects, offload | Frame shape; Win64 home slot | Frame slots | C | L | mega_afford_cache; component_weights; ai_weight_cache; offload | SysV has no home slots |
| spam_guard | Detours by return address; loop mid hooks | `ETHOS_MAX_POINTS`; loop runs; source paths | Ethics container; loop registers; `RtlVirtualUnwind` | C | L | weekly_ai; game_epoch; defines; mid_hook | Ethics half alone is B |
| fleet_ceiling | Detour on the construction-queue add | "CAddBuildableToQueueCommand id %u adding %s"; `NAVY_SIZE_MAX` | Item registry; slots; stride | B | M | weekly_ai | MSVC deleting destructor; Itanium thunks differ |
| combat_skip_empty | Detour on the combat map insert-or-find | UpdateShipParallel → micro update → insert | Map arrays; TEB `gs:0x48` | B | M | none | `{entry,inserted}` result in rax:rdx (inf.); clang may inline the insert (inf.) |
| combat_map_lean | Two call redirects, one asm relay | Shape hashes; one caller | 0xc0-byte slots | C | M | combat_skip_empty | Relay writes rdx; single-caller routine likely inlined (inf.) |
| ship_exp_idle | Detour on the experience routine | fleet_trace task → tail `jmp` | Ship and fleet offsets | B | M | ship_daily; weekly_ai; fleet_trace | Becomes a mid hook if clang inlines the tail call (inf.) |
| ai_ship_regen_weekly | Regen detour by return address | The update's call feeding the rate fields | Ship hull/armor/shield | B | M | ship_daily; weekly_ai; fleet_trace | |
| fleet_hibernate | Daily update and repair core detours | Task call with result unread; flag test | Fleet flags bit 9 | B | M | ship_daily; weekly_ai; fleet_trace | "Result unread" proofs redone on clang code |
| logistics_class_cache | Detour by call site plus naked hook | fleet_trace task → routine; job vtable | Movement, modifier, location slot | B | M | weekly_ai; fleet_trace | fleet_trace finds tasks through MSVC `std::function` vtables; rebuild for libstdc++ |
| ship_step_skip | Two mid hooks plus offload walk | UpdateShipParallel; shapes; register runs | r12/r15/rdi/rbx/rcx | C | L | mid_hook; offload; parallel_pool | Replays instructions by register number |
| aura_apply_skip | Two mid hooks plus offload | Shape-hash chain | Fleet aura fields | C | M | mid_hook; offload | Emulates MSVC instructions |
| strike_craft_speed | Five mid hooks plus offload | `strike_craft.cpp`; exact runs | Registers incl. the magic register | C | L | mid_hook; offload; parallel_pool | Largest measured offload gain (−8.7%) |
| strike_craft_skip | Mid hook at the manager loop head | strike_craft_speed routines | Manager, index registers | C | M | strike_craft_speed | Measured 0.9 ms/day |
| strike_angle_wrap | Code patch (two loops → closed form) | Exact bytes; period global's writer | Period 628400; registers | C | S | none | Small but codegen-bound |
| strike_craft_prefetch | Call redirect to an asm relay | Loop shape; task table | ebx/esi/r12 across the loop | C | M | strike_craft_speed | esi survives calls only on Win64 |
| hangar_refill | Second offload pass in ship_step_skip | Call shapes; write-set proof | Step frame; hangar layout | B | M | ship_step_skip | Blocked behind ship_step_skip |
| fleet_prefetch | Two call redirects through relays | Micro update shape | Loop registers incl. rdi | C | M | call_redirect | rdi across calls is Win64-only |
| micro_prefetch | Two call redirects plus a ship-loop part | Micro update shape | rdi, r15 | C | M | ship_step_skip; call_redirect | Same rdi problem |
| daily_ship_prefetch | Call redirect to a 6-stage relay | serial_update → caller; loop shapes | rdi/r12/rbp; frame list | C | M | fleet_hibernate; ai_ship_regen_weekly; weekly_ai | MSVC register and frame choices |
| resource_table_memo | Detours on two modifier steps plus memo | Pass addresses by hand; about 17 routines by shape | 8-argument signature; SRWLOCK | B | L | none | Pure steps, fixture-testable; review covers 17 routines |
| fleet_power_cache | Detour on CFleet::CalcMilitaryPower plus call-site cache | "Invalid scope for fleet power trigger in %s"; 19 GUI sites | Ships; game day; GUI thread | A | S | weekly_ai; gui_cache | Hidden-out signature changes (inf.) |
| fleet_upgrade_cache | Detour on CanAffordUpgrade plus replay | `FLEET_UPGRADE_CANT_AFFORD_*`, `SHIPS_NOT_UPGRADABLE` | CString's MSVC string; Win32 input | B | S | weekly_ai; gui_cache | Input epoch through SDL or X11 on Linux (inf.) |
| fleet_reinforce_throttle | Detour on the template grid update | `FLEET_MANAGER_NEW_TEMPLATE`, `NAVY_LIMIT_VALUE` | View fields; tick count | A | S | weekly_ai; gui_cache | |
| tooltip_cache | Call redirect at 2 sites plus a stand-in handler | Tooltip defines; call shapes | Slots; 4 CStrings; Win32 input | B | M | weekly_ai; call_redirect; gui_cache | `call_redirect` only matches `FF 90`; clang may use another form |
| cursor_path_cache | Detour on CalcCanMoveTo plus call-site cache | `FLEET_NO_PATH_SYSTEM_LOCKED`; callers | Manager, target key | A | S | weekly_ai; gui_cache | Feeds path_cache's discovery; port it first |
| path_day_cache | Detour on the path request plus epoch counters | 'ETA %.1f days' → builder and search | Context key; waypoint vector | B | M | weekly_ai; cursor_path_cache | Every offset read off MSVC instructions |
| cursor_eta_throttle | Same detour; 250 ms throttle | ETA site | As path_day_cache | B | S | path_cache; weekly_ai | Cheap once path_day_cache exists |
| route_line_throttle | Same detour; throttle at 2 renderer sites | Fleet sites in the idler walk | As path_day_cache | B | S | path_cache; weekly_ai | A clang tail call would break return-address keying (inf.) |
| path_keep_days | Naked entries on rebuilders and readers, TLS thread mark | A* call graph; MSVC-shaped readers; storm virtuals | Country tables; TEB TLS slot | C | L | path_day_cache; weekly_ai | Inlining would defeat the proof (inf.) |
| galaxy_offscreen_skip | Detour on the map entry's prepare plus a mid hook | `GALAXY_SHOW_STARNAME_ZOOM` → builder → prepare | Refresh byte; camera slot; viewport | B | M | mid_hook | Renderer fields may be backend-specific, D3D11 against GL (inf.) |
| planet_icon_resources | Offload via 4 mid hooks | `planet_map_icon` → constructor → helper | r15 viewer; frame slots | C | L | mid_hook; offload; parallel_pool | Needed a new shape for 4.6.2 already |
| tick_batch | Detour on CInGameIdler::CheckTick | `cmp [rip+C],0xa; cmovl` over define globals | Tick, speed, MP byte | A | S | render_cap's HandleTurnTick rule | `tick_batch_size` is pure |
| colony_monthly_batch | Detours on the monthly pass, rebuild, cached values, flush | Verifier; OnAddPops/OnRemovePops sites | Colony and node fields | B | M | modifier_cascade_gate's rebuild | C if clang inlines the 57–137-byte routines (inf.) |
| flag_simd | Whole-routine replacement (SSE2 scan) | Next to 'Invalid script flag at %s' | MSVC string size +0x248; slot 0xf8 | B | S | none | Checked: the Linux scan is scalar, so it applies; faster only above roughly 9 to 16 flags |
| modifier_scan | Whole-routine replacement of 2 lookups | Exact match to the 4.6.0 MSVC listing | Container and type-table offsets | B | M | none | Needs a new reference listing from the Linux code |
| component_weights | Offload via 3 mid hooks | "component_template." + ".ai_weight"; shape hash | Win64 home slots; `RtlLookupFunctionEntry` | C | L | phase_map; ai_weight_cache; offload; mid_hook | Stack walk moves to `.eh_frame` |
| tech_scan | Offload via 3 mid hooks | `technology_status.cpp`; shape hashes | Frame slots; tech flags | C | L | offload; parallel_pool; mid_hook; phase_map | Write-set proof redone on clang code |
| modifier_cascade_gate | Detour on InvalidateChildren, hash-gated cascade | Verifier; country and relay node sites | SRWLOCK at node +0x110 | B | M | colony_monthly_batch's rebuild | A pthread mutex is larger than 8 bytes, shifting later offsets (inf.) |
| modifier_coalesce | Policy on the cascade gate | Runtime decoder of `lea rbx,[rcx+X]` | Node offsets | B | S | modifier_cascade_gate; weekly_ai; game_epoch | Runtime decoder is MSVC-register specific |

## Counts

| Class | Features | Effort | Features |
|---|---:|---|---:|
| A | 9 | S | 28 |
| B | 46 | M | 39 |
| C | 22 | L | 15 |
| D | 5 | | |

The table has one row for each of the 82 features in the 4.6.2 stable list, and no others.

## Cross-cutting facts behind most B and C ratings

- **Hidden return pointers.** MSVC returns a class from a member function through a pointer after `this`. Itanium
  returns a trivially copyable class of 16 bytes or less in `rax:rdx`. Every typedef for such a routine changes.
- **Vtable slots.** Itanium has two destructor slots where MSVC has one; every slot after the destructor shifts by 8,
  and MSVC's "delete with flag 1" calls become calls to the deleting destructor.
- **Callee-saved registers.** Win64 preserves `rdi` and `rsi`; SysV doesn't.
- **`std` layouts.** MSVC `std::string` is read directly by about eight features, `std::function` by two, `SRWLOCK` by
  one. Engine containers are Paradox code and probably keep their shape (inf.), but class offsets need one audit per
  class: `CCountry` is 0x50 smaller on Linux.
