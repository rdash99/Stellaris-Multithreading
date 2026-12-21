#pragma once
#include "smt_api.hpp"
#include <cstddef>
#include <cstdint>

namespace smt {
// One reviewed routine of one executable. size==0 means the build does not use it.
struct Routine { std::uintptr_t rva=0; std::size_t size=0; const char* sha256=nullptr; };
// One replaced run of a mid-routine hook (mid_hook.hpp): its routine (hash-checked), the run's address, length and
// reviewed bytes.
struct MidSite { Routine routine; std::uintptr_t site=0; std::uint32_t length=0; std::uint8_t original[16]{}; };
// The exact integer square root (feature isqrt_exact, second mask word; isqrt_exact.hpp): one inlined Newton loop, its
// routine (hash-checked), the loop's first and exit addresses, its registers N, X and P (x64 numbers), the bytes the
// jump covers and the body's length up to its `jl loop`; found and proven by tools/isqrt_sites.py.
constexpr std::size_t isqrt_site_capacity=80;
struct IsqrtSite { Routine routine; std::uintptr_t loop=0, exit=0; std::uint8_t n=0, x=0, p=0, cover=0, body_length=0; };
struct IsqrtLayout { IsqrtSite sites[isqrt_site_capacity]; std::size_t count=0; };
// Texture read-ahead (feature asset_read_ahead, second mask word; asset_read_ahead.hpp): the engine's texture file load
// (five arguments) and the file system's open, read and close it calls; proven by tools/asset_read_ahead.py.
struct AssetReadAheadLayout { Routine texture_load, file_open, file_read, file_close; };
// `body` indexes the trace dependency a forwarding entry jumps to, or is -1 for an entry with its own body.
struct TraceTarget { std::uint32_t id; const char* name; std::uintptr_t rva; std::size_t size; const char* sha256; std::int32_t body; };
// Private TLS layout read by the task-context fast path. Not a Windows TLS API contract.
struct TaskContextLayout { std::size_t flags_offset=0; std::size_t pointer_offset=0; };
// Private TLS layout of the per-thread modifier scratch cache: initialized flag (bit 0), then inline
// 16-byte {token, value} entries indexed by descriptor +16.
struct ModifierScratchLayout { std::size_t flags_offset=0; std::size_t entries_offset=0; std::uint32_t inline_count=0; };
// Modifier-manager byte flags the whole-flush trace target gates on. Standalone tests only; no hook reads them.
struct TraceFlushLayout { std::size_t disabled=0; std::size_t busy=0; std::size_t pending=0; };

// The engine's own evaluator of the script trigger is_multiplayer: a pointer global and a byte flag in the object it
// points to. The DLL checks `routine` before reading either (parallel_guard.hpp). Empty when the build has none.
struct MultiplayerGuard { Routine routine; std::uintptr_t global_rva=0; std::size_t flag_offset=0; };

// One engine define the DLL tunes in memory (feature define_tuning). `thunk` is the define's registration stub, which
// loads the section and key strings, the global and the typed reader by RIP-relative address. int32 globals hold the
// integer; fixed64 globals hold the value times 100000. The tuned value is written only over the vanilla value.
enum class DefineKind : std::uint32_t { int32=0, fixed64=1 };
struct DefineTuning { const char* name; Routine thunk; std::uintptr_t global_rva; DefineKind kind; std::int64_t vanilla; std::int64_t tuned; };
// The engine's typed define readers, which every registration thunk tail-calls.
struct DefineReaders { Routine int32; Routine fixed64; };
// One fleet or ship parallel-for kernel the fleet_trace feature observes (fleet_trace.hpp). `abi` 0: the argument is
// the work state itself ({next claim, ..., total at +0x18, chunk at +0x20}); 1: it is the parallel-for callable and the
// state is the pointer at +8. Tests use `abi`; the hook forwards the one argument either way.
struct FleetTraceTarget { std::uint32_t id; const char* name; std::uintptr_t rva; std::size_t size; const char* sha256; std::uint32_t abi; };

// Weekly AI (feature weekly_ai): the base AI planner the DLL gates, the country update that tail-calls it,
// the engine's date helpers (fixture only), and the fields the gate reads. Empty when the build does not offer it.
struct WeeklyAiLayout {
    Routine planner; Routine country_update; Routine date_helpers;
    std::uintptr_t day_of_week_rva=0, absolute_day_rva=0;          // entries inside date_helpers; tests only
    std::uintptr_t game_state_global_rva=0; std::size_t date_offset=0; std::int32_t date_epoch=0; std::int32_t hours_per_day=0;
    std::uintptr_t country_registry_global_rva=0;
    std::size_t registry_entries_offset=0, registry_count_offset=0, registry_entry_stride=0, registry_entry_object_offset=0;
    std::size_t country_id_offset=0, human_players_offset=0;       // CCountry: full id; human players (is_ai reads 0)
    std::size_t ai_country_offset=0; std::uintptr_t country_ai_vtable_rva=0; // CCountryAI: its country's id; its vtable
    std::uint32_t cadence_days=0;
    Routine at_war_evaluator; std::size_t at_war_offset=0;          // is_at_war: CCountry war count (0 = at peace)
    // The planner's own week, month and year counters, in that order: a dword in the AI object, the value it is reset
    // to, and the AI's virtual update called when it runs out. The gate runs them on a held day (tools/ai_cadence.py).
    struct AiCounter { std::size_t offset=0; std::int32_t reset=0; std::size_t slot=0; };
    AiCounter counters[3]{};
    // C6 (ai_unmet_monthly): the engine's relation flags routine (country, out, other), the has_communications
    // evaluator that calls it (hash-checked), the flag bit it tests, and the cadence of an AI that has not met a human.
    Routine relation_flags; Routine has_communications; std::uint32_t communications_bit=0; std::uint32_t unmet_cadence_days=0;
};

// Weekly jobs (feature weekly_jobs; weekly_jobs.hpp): the daily job pass the DLL filters, the job driver it
// calls, the engine's host resolver, and the fields that lead from a colony id to its owner. Registries share the
// weekly AI layout's registry_* fields. Empty when the build does not offer it.
struct ColonyHost { std::uintptr_t registry_global_rva=0; std::size_t id_offset=0, interface_offset=0; };
struct WeeklyJobsLayout {
    static constexpr std::size_t stand_in_size=0x40;                // the hook's stand-in manager; both fields fit in it
    Routine daily_jobs; Routine job_driver; Routine host_resolver;
    std::size_t manager_ids_offset=0, manager_count_offset=0;       // colony manager: id list, its count
    std::uintptr_t colony_registry_global_rva=0; std::size_t colony_id_offset=0, colony_host_offset=0;
    ColonyHost hosts[2];                                             // handle type 0; every other live type
    std::size_t owner_slot_offset=0;                                 // host interface vtable: owner getter
};

// One reviewed in-place code patch (code_patch.hpp). `routine` is the whole engine routine that holds `site`;
// the DLL writes `patched` over `original` only while that routine holds exactly its reviewed bytes. `feature` is the
// one feature bit that turns the patch on.
constexpr std::size_t code_patch_max_bytes = 16;
struct CodePatch {
    std::uint64_t feature; const char* name; Routine routine; std::uintptr_t site; std::uint32_t length;
    std::uint8_t original[code_patch_max_bytes]; std::uint8_t patched[code_patch_max_bytes];
};
// Render cap (feature render_cap; render_cap.hpp): the engine's RenderFrame and its per-tick micro update,
// how many inlined call sites call RenderFrame (discovery evidence, pinned by tests), and the policy.
struct RenderCapLayout {
    Routine render_frame; Routine micro_update; std::uint32_t call_sites=0; std::uint32_t max_fps=0; std::uint32_t running_window_ms=0;
};

// Research cadence (feature research_cadence; research_cadence.hpp): the research speed modifier routine the
// DLL caches for held AI countries, its caller on the daily path, and the research daily update. A research status is
// embedded in its country at `status_offset` and points back to it at `owner_offset`. Uses the weekly AI layout's
// date and country fields. The daily update calls the gain routine only on its research day: when the weekly AI
// layout's day count modulo `month_days` is `research_day` (once a month, every country the same day); 0 days means
// the gate is not recorded. Empty when the build does not offer it.
struct ResearchCadenceLayout {
    Routine modifier; Routine gain; Routine daily_update;
    std::size_t owner_offset=0, status_offset=0; std::uint32_t categories=0;
    std::uint32_t month_days=0, research_day=0;
};

// Combat skip-empty (feature combat_skip_empty; combat_skip_empty.hpp): the static fleet id ->
// SCombatParticipants map's insert the DLL hooks, the micro update that empties the map each tick and reads it, the map's
// entry count, and the SCombatParticipants layout: `array_count` arrays `array_stride` apart whose counts start at
// `first_count_offset`, then a 16-bit field at `tail_offset`. `inserted_offset` is the result's flag. Empty when the
// build does not offer it.
struct CombatSkipEmptyLayout {
    Routine insert; Routine micro_update; std::uintptr_t count_rva=0;
    std::size_t first_count_offset=0, array_stride=0; std::uint32_t array_count=0; std::size_t tail_offset=0, inserted_offset=0;
};

// Fleet power cache (feature fleet_power_cache; fleet_power_cache.hpp): CFleet::CalcMilitaryPower, the fleet's
// ship array and its count, how long a kept answer lives, and the reviewed GUI call sites the cache may answer. Each
// site is a call to `power` inside its reviewed `routine` (the unwind span that holds it).
struct GuiCallSite { std::uintptr_t site=0; Routine routine; };
struct FleetPowerCacheLayout {
    Routine power; std::size_t ships_offset=0, ship_count_offset=0; std::uint32_t max_age_ms=0;
    const GuiCallSite* sites=nullptr; std::size_t site_count=0;
};
// Fleet upgrade cache (feature fleet_upgrade_cache; fleet_upgrade_cache.hpp): NFleetUtil::CanAffordUpgrade,
// the engine's CString append it writes the reason with, where a CString keeps its text, the fleet's ship array, the
// policy, and the reviewed upgrade button site.
struct FleetUpgradeCacheLayout {
    Routine afford; Routine append; std::size_t ships_offset=0, ship_count_offset=0, reason_text_offset=0;
    std::uint32_t max_age_ms=0, settle_ms=0; const GuiCallSite* sites=nullptr; std::size_t site_count=0;
};
// Fleet reinforce throttle (feature fleet_reinforce_throttle; fleet_reinforce_throttle.hpp): the fleet
// manager's template grid update, where the view keeps its grid controller and its expensive-frame flag, the interval,
// and the reviewed call site in the view's update.
struct ReinforceThrottleLayout {
    Routine grid_update; std::size_t controller_offset=0, flag_offset=0; std::uint32_t interval_ms=0;
    const GuiCallSite* sites=nullptr; std::size_t site_count=0;
};

// Tooltip cache (feature tooltip_cache; tooltip_cache.hpp): CTooltipManager::Update, whose two six-byte
// provider calls are redirected (call_redirect.hpp), and the slot each one calls: the hovered object's tooltip handler
// getter and the idler's BuildToolTip. The idler global, its input device and the device's mouse position slot, read
// as Update reads them. The engine's CString assign the kept text is written back with, and the tooltip's layout:
// `strings` engine strings `string_size` apart (the text `text_offset` into each), then `state_size` bytes of plain
// state at `state_offset`. `reset` is the engine's tooltip reset (tests only). Empty when the build does not offer it.
struct TooltipCacheLayout {
    Routine update; Routine assign; Routine reset;
    std::uintptr_t handler_site=0, idler_site=0, mouse_site=0;
    std::uint32_t handler_slot_offset=0, build_slot_offset=0, mouse_slot_offset=0;
    std::uintptr_t idler_global_rva=0; std::size_t input_offset=0;
    std::uint32_t strings=0; std::size_t string_size=0, text_offset=0, state_offset=0, state_size=0;
    std::uint32_t max_age_ms=0, settle_ms=0;
};

// Cursor path cache (feature cursor_path_cache; cursor_path_cache.hpp): CFleetMovementManager::CalcCanMoveTo,
// how long a kept answer lives, and the reviewed GUI call sites (the cursor update and the map's hover indicator).
struct CursorPathCacheLayout {
    Routine can_move; std::uint32_t max_age_ms=0; const GuiCallSite* sites=nullptr; std::size_t site_count=0;
};

// Megastructure affordability cache (feature mega_afford_cache; mega_afford_cache.hpp): CMegaStructureType::
// CanAfford, hooked to answer from a per-search cache, and CAIInteriorMinister::FindBestPositionForMegaStructure, hooked
// to open and close that cache. Empty when the build does not offer it.
struct MegaAffordLayout { Routine can_afford; Routine find_best; };

// Fast save writer (feature save_fast_writer; save_writer.hpp): the memory file's data write, text write and
// size query, the blob append and grow they rely on, the four writer entries the DLL hooks, the routines those call,
// and the token table's getter and rebuild. Then the fields the hooks read: the file's blob and position, the blob's
// data, capacity and size, the writer's depth, file and binary flag, the token table's entries and counts, the text
// field of an engine string, the three virtual slots (byte offsets), and the three token ids the hooks name.
// tools/save_writer.py checks every field against the instructions. Empty when the build does not offer it.
struct SaveWriterLayout {
    Routine write_data; Routine get_size; Routine write_text; Routine blob_append; Routine blob_grow;
    Routine write_token; Routine write_indent; Routine write_key; Routine write_string;
    Routine write_token_value; Routine write_many; Routine write_raw; Routine lexer_table; Routine lexer_rebuild;
    std::size_t file_blob=0, file_position=0, blob_data=0, blob_capacity=0, blob_size=0;
    std::size_t writer_depth=0, writer_file=0, writer_binary=0;
    std::size_t lexer_entries=0, lexer_built=0, lexer_wanted=0, lexer_entry_size=0, string_text=0;
    std::size_t slot_write_text=0, slot_write_data=0, slot_get_size=0;
    std::uint32_t token_end_of_line=0, token_indent=0, token_fixed_point=0;
};

// Tick batching (feature tick_batch; tick_batch.hpp): CInGameIdler::CheckTick, hooked, and HandleTurnTick,
// whose AI tick and day length the batches respect (hash-checked only). The game state global and its tick of the day;
// the idler's speed index and multiplayer byte; the per-speed turn-time table and its length; the
// NUM_COMMANDS_PER_TURN define and g_nTicksPerTurn. Empty when the build does not offer it.
struct TickBatchLayout {
    Routine check_tick; Routine turn_tick;
    std::uintptr_t game_state_global_rva=0; std::size_t state_tick_offset=0, idler_speed_offset=0, idler_multiplayer_offset=0;
    std::uintptr_t turn_times_rva=0; std::uint32_t speed_count=0;
    std::uintptr_t commands_per_turn_rva=0, ticks_per_turn_rva=0; std::uint32_t ai_tick=0, day_ticks=0;
};

// Fast save formats (feature save_fast_format; save_format.hpp): the engine's sprintf and snprintf thunks the
// DLL hooks, the vsnprintf the second one calls, the getter of the runtime's option word, the runtime's printf entry,
// and the option bit each thunk ORs in. tools/save_format.py checks the thunks against the instructions. Empty when
// the build does not offer it.
struct SaveFormatLayout {
    Routine sprintf_thunk; Routine snprintf_thunk; Routine vsnprintf; Routine options_getter; Routine runtime;
    std::uint64_t sprintf_option=0, snprintf_option=0;
};

// Modifier cascade gate (feature modifier_cascade_gate; modifier_cascade_gate.hpp): the cascade routine the
// DLL hooks, the node rebuild routine it calls, the enqueue routine every held site calls next, and the two modifier
// routines the content layout is read from (merge a modifier in, append a parent record). Then the fields the gate
// reads: the node's lock and modifier, the modifier's entry array and parent-record array with their record sizes and
// fields, and the byte offset of the hash virtual in a source name's table. `sites` are the full-mask cascade calls
// the gate holds, each inside a hash-checked routine (the same record the GUI caches use for a reviewed call site).
// tools/modifier_cascade_gate.py checks every field against the instructions. Empty when the build does not offer it.
struct CascadeGateLayout {
    Routine cascade; Routine rebuild; Routine enqueue; Routine merge; Routine append_parent;
    std::size_t node_lock=0, node_modifier=0;
    std::size_t entries=0, entry_count=0, entry_size=0, entry_type=0;
    std::size_t parents=0, parent_count=0, parent_size=0, parent_multiplier=0, parent_name=0, parent_category=0;
    std::size_t name_hash_slot=0; std::uint32_t call_length=0;
    const GuiCallSite* sites=nullptr; std::size_t site_count=0;
};

// Colony monthly batch (feature colony_monthly_batch; colony_batch.hpp): the colony's monthly pass, the node
// rebuild routine, the cached-values routine and the modifier manager's flush, which the DLL hooks; the node clear
// and colony invalidation routines it calls; and the routine that holds the pass's one call (hash-checked). Then the
// colony's node, its modifier, its flag word and the flag bit that selects a clear over a rebuild. `cached_sites` are
// the cached-value calls of the forced refreshes; `group_sites` are the rebuild calls for a pop group's node. Each
// site sits inside a hash-checked routine. tools/colony_monthly_batch.py checks every field against the
// instructions. Empty when the build does not offer it.
struct ColonyBatchLayout {
    Routine monthly_pass; Routine rebuild; Routine cached_values; Routine flush; Routine clear; Routine invalidate; Routine pass_caller;
    std::size_t colony_node=0, colony_modifier=0, colony_flags=0; std::uint32_t clear_node_bit=0, call_length=0;
    const GuiCallSite* cached_sites=nullptr; std::size_t cached_site_count=0;
    const GuiCallSite* group_sites=nullptr; std::size_t group_site_count=0;
};

// Modifier value lookups (feature modifier_scan; modifier_scan.hpp): the general lookup (container, out, id) and the
// paired one (owner, out, container, id), the type table global and the map routine the paired one calls (RVAs),
// then the container's id array, count and value array, a value entry's stride, the type table's entry stride, flags
// offset and capped bit, and the cap. tools/modifier_scan.py checks each against the reviewed listings.
struct ModifierScanLayout {
    Routine general; Routine paired;
    std::uintptr_t type_table_rva=0, map_rva=0;
    std::size_t container_ids=0, container_count=0, container_values=0, value_stride=0, type_stride=0, type_flags=0;
    std::uint32_t capped_bit=0; std::int64_t cap=0;
};

// Flag scan (feature flag_simd; flag_scan.hpp): the has-flag trigger's evaluator, hooked. Then the trigger's
// dynamic-flag quad word, its 16-bit flag id and the table offset of its container virtual, and the container's id
// array and count. tools/flag_scan.py checks every field against the instructions. Empty when not offered.
struct FlagScanLayout {
    Routine has_flag;
    std::size_t trigger_dynamic=0, trigger_flag=0, trigger_get_flags=0, flags_ids=0, flags_count=0;
};

// AI weight cache (feature ai_weight_cache; ai_weight_cache.hpp): the weight factor routine and the country AI
// update, which the DLL hooks, and the scope constructor the scope layout was read from (hash-checked). Then the scope
// table every plain scope object starts with (an RVA), the identity bytes of a scope, its three links, its saved
// targets pointer and its parameter count. tools/ai_weight_cache.py checks every field against the instructions.
// Empty when the build does not offer it.
struct AiWeightLayout {
    Routine weight_factor; Routine country_update; Routine scope_constructor;
    std::uintptr_t scope_table_rva=0;
    std::size_t scope_identity=0, scope_identity_size=0, scope_root=0, scope_from=0, scope_previous=0, scope_targets=0, scope_parameter_count=0;
};

// Rule cache (feature rule_cache; ai_update_caches.hpp): the game rule evaluator, hooked. tools/ai_update_caches.py
// checks it against the instructions. Empty when the build does not offer the feature.
struct AiUpdateCachesLayout { Routine game_rule; };

// Everything version-specific about one exact executable, generated from its
// reviewed manifest (research/builds/<id>/manifest.json). A feature bit absent
// from `features` is unavailable on that build and is never hooked.
// mimalloc heap (feature mimalloc_heap; heap_swap.hpp): the static C runtime's five heap routines, all hooked,
// and its heap handle global (evidence only). Then the engine's shared scripted trigger instance builder and the
// cache's release, both hooked to run under one lock (instance_lock.hpp). Then the engine's deferred modifier
// links (modifier_links.hpp): the script value's destructor (hooked), the run that loads the link registry before
// the link pass's loop, the registry global, the register the run loads, and the registry's data pointer, count and a
// link's target offsets, all proven by tools/heap_swap.py. Empty when the build does not offer it.
struct HeapSwapLayout { Routine malloc_base; Routine calloc_base; Routine realloc_base; Routine free_base; Routine msize_base;
                        std::uintptr_t crt_heap_rva=0; Routine instance_build; Routine instance_release;
                        Routine value_release; MidSite link_pass; std::uintptr_t link_registry_rva=0;
                        std::uint32_t link_register=0; std::size_t link_data_offset=0, link_count_offset=0,
                        link_target_offset=0; };

// Ship daily update (features ship_exp_idle and ai_ship_regen_weekly; ship_daily.hpp): task 101's per-ship
// update, its tail-called experience routine and its regen-rate routine (both hooked), the engine's ship -> owner chain
// (hash-checked: it holds the fleet and country lookups the hooks repeat), and the update's return address after its
// regen call. Then the fields, every one read from the instructions by tools/ship_daily.py: the fleet registry and null
// fleet globals (registry shape as the weekly AI layout's), the ship's fleet id and the fleet's full id, the fleet's
// combat record, its participant count and the fleet's combat flag, the SHIP_EXP_GAIN_COMBAT define, the fleet's owner
// id, and the ship's hull, armor and shield values, maxima, cap ratios and regen rates. Empty when not offered.
struct ShipDailyLayout {
    Routine update; Routine experience; Routine regen; Routine owner; std::uintptr_t regen_return=0;
    std::uintptr_t fleet_registry_rva=0, null_fleet_rva=0; std::size_t ship_fleet_id=0, fleet_id=0;
    std::size_t fleet_combat=0, combat_count=0, fleet_combat_flag=0; std::uintptr_t exp_gain_rva=0; std::size_t fleet_owner_id=0;
    std::size_t hull=0, hull_max=0, hull_rate=0, armor=0, armor_max=0, armor_ratio=0, armor_rate=0;
    std::size_t shield=0, shield_max=0, shield_ratio=0, shield_rate=0;
};

// Logistics class cache (feature logistics_class_cache; logistics_cache.hpp): the class routine (hooked),
// task 114's kernel (hash-checked: it holds the site) and the pass's driver (hooked), the site, then the fields
// tools/logistics_cache.py reads from the class routine in order: the docked test (movement manager offset, its test
// routine, dock state byte and value, modifier container, id and value routine, docked define global), the location
// virtual (fleet offset, vtable byte offset) and the system id it returns, the system registry, the system's full id
// and the null system, the system's owner id, the null country and the fleet's owner id. Countries use the weekly AI
// layout's registry and id. Empty when not offered.
struct LogisticsCacheLayout {
    Routine class_routine; Routine kernel; Routine driver; std::uintptr_t site=0;
    std::size_t movement_offset=0; std::uintptr_t docked_test_rva=0; std::size_t dock_state=0; std::uint8_t dock_state_value=0;
    std::size_t modifier_container=0; std::uint32_t modifier_id=0; std::uintptr_t modifier_value_rva=0, docked_global_rva=0;
    std::size_t location_offset=0, location_slot=0; std::uintptr_t system_registry_rva=0; std::size_t location_system_id=0, system_id=0;
    std::uintptr_t null_system_rva=0; std::size_t system_owner_id=0; std::uintptr_t null_country_rva=0; std::size_t fleet_owner_id=0;
};

// Path cache (features path_day_cache and cursor_eta_throttle; path_cache.hpp): the general path request
// (hooked), the search context builder the hook makes its key with, the waypoint append it writes kept paths back with,
// and the all-pairs table builder and a system's owner-change handler (both hooked; their entries move the path epoch).
// Then what tools/path_cache.py reads from the request and the append: the out path's waypoint count, the waypoint
// vector in it (its count, buffer and capacity) and the waypoint size; a position's fields (offset, size) and its
// system id; the fleet's id; the validity slot of the fourth argument; the search context's size and its owner. The
// ETA throttle's age, the longest path kept, the eleven fleet sites and the ETA site. Empty when not offered.
// path_keep_days (second word, bit 22) adds: the search parameter builder (called for the key) and the fleet's
// validity object and slot the search tests before it; the three table rebuilders, the storm add and remove virtuals
// and the game-load fixup (all hooked; naked entries); the live routines whose entries mark a computation as reading
// state no writer bounds; the size of the parameters; the owner's three path tables the search reads (data pointer and
// count of each: lanes, systems at two bytes, countries), its intel table and remembered-system list (data, count,
// entry size); its flags object and flags, and the flag bit that switches the intel rules; the intel debug byte, the
// rule global a systems-table fallback reads, and the storm table global. Empty when not offered.
struct PathCacheLayout {
    static constexpr std::size_t max_live=16;
    Routine request; Routine context; Routine insert; Routine builder; Routine owner_changed;
    std::size_t out_count_offset=0, vector_offset=0, vector_count_offset=0, vector_data_offset=0, vector_capacity_offset=0;
    std::size_t waypoint_size=0, position_offset=0, position_size=0, system_id_offset=0, fleet_id_offset=0, valid_slot=0;
    std::size_t context_size=0, context_owner_offset=0; std::uint32_t eta_max_age_ms=0, max_waypoints=0;
    const GuiCallSite* sites=nullptr; std::size_t site_count=0; const GuiCallSite* eta_sites=nullptr; std::size_t eta_site_count=0;
    Routine params; Routine rebuild_nodes; Routine rebuild_systems; Routine rebuild_relations;
    Routine storm_add; Routine storm_remove; Routine load_fixup;
    const Routine* live=nullptr; std::size_t live_count=0;
    std::size_t params_size=0, fleet_valid_object=0, fleet_valid_slot=0;
    std::size_t nodes_data=0, nodes_count=0, systems_data=0, systems_count=0, relations_data=0, relations_count=0;
    std::size_t intel_data=0, intel_count=0, memory_data=0, memory_count=0, memory_entry_size=0;
    std::size_t flags_object=0, flags_offset=0; std::uint32_t intel_override_bit=0;
    std::uintptr_t intel_global_rva=0, system_rule_rva=0, storm_table_rva=0;
    // route_line_throttle (second word, bit 23): the two fleet sites whose routines draw the route line of each
    // of the player's selected fleets every drawn frame (a subset of `sites`).
    const GuiCallSite* route_sites=nullptr; std::size_t route_site_count=0;
};

// AI fixes on mid-routine hooks (features ai_colony_ships, ai_construction_ships, ai_boss_threat_floor;
// ai_mid_fixes.hpp), each on a MidSite. Then the fields the handlers read, every one proven by tools/ai_mid_fixes.py: the colony fleet's ship
// count and full id; BuildStation (hooked), the two loads of CONSTRUCTION_SHIP_DISTANCE_PENALTY with the register each
// loads (x64 number) and the define; the boss branch's write, the epilogue it jumps to, BOSS_MILITARY_POWER, the
// fleet's cached military power and the getter that returns it (evidence). Empty when not offered.
struct AiMidFixesLayout {
    MidSite colony; std::size_t ships_offset=0, fleet_id_offset=0;
    Routine build_station; MidSite loads[2]; std::uint32_t load_registers[2]{}; std::uintptr_t penalty_rva=0;
    MidSite boss; std::uintptr_t boss_resume=0, boss_define_rva=0; std::size_t cached_power_offset=0; Routine power_getter;
    // ai_opportunist_wars: the pass's first two instructions, the join, then the frame slot of the target, the country's
    // war count and war id array, personality and its opportunist flag, the country id, the war's id, its attacker and
    // defender sides (data +8, count +0x14), member stride and id, the country's fleet power; then the war and country
    // registries and the null country and war (RVAs of the globals).
    MidSite opportunist; std::uintptr_t opportunist_join=0;
    std::size_t target_slot=0, war_count=0, wars=0, personality=0, opportunist_flag=0, country_id=0, war_id=0, attackers=0,
                defenders=0, member_stride=0, member_id=0, power=0;
    std::uintptr_t war_db_rva=0, country_db_rva=0, null_country_rva=0, null_war_rva=0;
    // ai_war_plan_check: the war score (hooked), CreateEmptyAction and the declare-war action's destroy, Init and
    // IsPossible (all hash-checked); the toggle of the preparing bit (the run); the relation's country id and the
    // country's id, the country registry, the declare-war type and its vtable; the AI's flags field, its preparing and
    // strategic-refresh bits.
    Routine war_score, action_factory, action_destroy, action_init, action_possible; MidSite war_refresh;
    std::size_t relation_country=0, war_country_id=0; std::uintptr_t war_country_db_rva=0; std::uint32_t declare_war_type=0;
    std::uintptr_t declare_war_vtable_rva=0; std::size_t ai_flags=0; std::uint32_t preparing_bit=0, need_refresh_bit=0;
};

// AI build plan (ai_build_plan.hpp): the walk (hooked at its entry for keep; holds both runs), the plan's
// Clear, the item check, ResolveColony, HasQueued and CreateBuildPlan (all hash-checked); the keep run (mov rcx,[rsp+SLOT] ;
// call Clear) and where it resumes; the skip run (je end) and its two continuations (check passed, loop continue); the
// minister's strategy, the strategy's plan, the array's data and count, the item size, the frame slot holding the plan,
// the null buildable global, and the colony sub-object and virtual slot of the usable test.
struct AiBuildPlanLayout {
    Routine walk, clear, check, resolve_colony, has_queued, create_plan;
    MidSite keep; std::uintptr_t keep_resume=0;
    MidSite skip; std::uintptr_t skip_passed=0, skip_failed=0;
    std::size_t strategy=0, plan=0, array_data=0, array_count=0, item_size=0, frame_slot=0;
    std::uintptr_t null_buildable_rva=0;
    std::size_t colony_check_object=0, colony_check_slot=0;
};

// Numeric fixes (numeric_fixes.hpp): AddResource (hash-checked) and its two in-place patches, each a
// site, its length and its original and patched bytes.
#if defined(_WIN32)
inline constexpr std::size_t numeric_fix_max_bytes = 4;
#else
inline constexpr std::size_t numeric_fix_max_bytes = 16;
#endif
struct NumericFixesLayout {
    Routine add_resource;
    std::uintptr_t sites[2]{}; std::uint32_t lengths[2]{}; std::uint8_t original[2][numeric_fix_max_bytes]{}, patched[2][numeric_fix_max_bytes]{};
};

// Pulse spread (pulse_spread.hpp; second mask word): the routines holding the three call sites and the
// routines the fire calls (all hash-checked); each site's 5-byte call and the return address the hooks compare; the
// on_action database global and the two pulse slots; the country type's event flag; the scope's size, root fields
// and country type; the random routine's file and line; the daily callee's argument (country + offset).
struct PulseSite { std::uintptr_t site=0; std::uint8_t original[5]{}; std::uintptr_t resume=0; };
struct PulseSpreadLayout {
    Routine monthly_update, yearly_update, daily_update, runner, scope_ctor, scope_reset, scope_deleting_dtor, scope_dtor, random, daily_callee;
    PulseSite monthly, yearly, daily;
    std::uintptr_t on_action_db_global_rva=0; std::size_t monthly_slot=0, yearly_slot=0;
    std::size_t country_type_offset=0, country_type_flags_offset=0; std::uint32_t pulse_flag_shift=0;
    std::size_t scope_size=0, scope_type_offset=0, scope_id_offset=0; std::uint64_t scope_country_type=0;
    std::uintptr_t random_file_rva=0; std::uint32_t random_line=0;
    std::size_t daily_argument_offset=0;
};

// AI threat day cache (threat_cache.hpp; second mask word): the system threat sum (hash-checked), the
// system id field the key reads, the script trigger's call (never cached), and each reviewed AI call site: its 5-byte
// call and the routine holding it (hash-checked). The hook compares its return address with site + 5.
constexpr std::size_t threat_site_capacity=16;
struct ThreatSite { std::uintptr_t site=0; std::uint8_t original[5]{}; Routine routine; };
struct ThreatCacheLayout {
    Routine threat; std::size_t system_id_offset=0; std::uintptr_t trigger_site=0;
    ThreatSite sites[threat_site_capacity]{}; std::uint32_t site_count=0;
};

// Scripted trigger cache (scripted_trigger_cache.hpp; second mask word): the scripted trigger class's
// evaluation (hash-checked), hooked. Its window is the AI weight cache's (AiWeightLayout). Empty when not offered.
struct ScriptedTriggerLayout { Routine evaluate; };

// Country write watch (Feature2::country_write_watch; country_write_watch.hpp): the subtrees of the country
// daily update that can be watched, the country class, and the shared globals watched beside the countries. Countries
// are found through the weekly AI layout's registry. Empty when the build does not offer it.
// A candidate's first argument is its country plus `country_offset`; `call_site_rva` is its one direct call.
struct WatchCandidate { const char* name; Routine routine; std::size_t country_offset; std::uintptr_t call_site_rva; };
// `size` bytes at `rva`, or, for a pointer, `size` bytes at the address the pointer at `rva` holds.
struct WatchedGlobal { const char* name; std::uintptr_t rva; std::size_t size; bool pointer; };
constexpr std::size_t watch_candidate_capacity=8;
// Memory a candidate's country owns outside its object (country_owned.hpp): a list the candidate's first argument
// holds at `list_offset`, with an int32 count at `count_offset`. `registry_global_rva` 0: the list holds object pointers
// (8 bytes each). Otherwise it holds int32 ids, each found in the registry the global points to: entry
// (id & `index_mask`) of `registry_entry_stride` bytes at the registry's `registry_entries_offset`, its object at
// `registry_entry_object_offset`, below the registry's int32 count at `registry_count_offset`, and the object's own id
// at `object_id_offset`. Either way an object counts only when its first word is `vtable_rva`, and it is
// `object_size` bytes (read from its deleting destructor's sized delete).
struct WatchOwnedList {
    const char* name; std::size_t candidate; Routine deleting_destructor;
    std::size_t list_offset, count_offset; std::uintptr_t vtable_rva; std::size_t object_size;
    std::uintptr_t registry_global_rva; std::size_t registry_entries_offset, registry_count_offset, registry_entry_stride,
        registry_entry_object_offset, object_id_offset; std::uint32_t index_mask;
};
// The executable's per-thread scratch pool: its thread_local initializer (hash-checked) stores a pointer to a
// `pool_size`-byte pool at `tls_slot_offset` of the executable's TLS block (slot 0 of the thread's TLS array), and the
// on-demand initialisation has run once the byte at `tls_guard_offset` is set. The pool holds two pointer vectors of
// 0x18 bytes each (vtable, data, int32 capacity, int32 count); the first one's entries are buffers of `buffer_size`
// bytes with the vtable `buffer_vtable_rva`, whose own data holds `element_size`-byte elements. Script triggers borrow
// these buffers and give them back, so on any thread they are that thread's own. Empty (initializer.size 0) when not offered.
struct WatchThreadScratch {
    Routine initializer; std::size_t tls_slot_offset=0, tls_guard_offset=0, pool_size=0;
    std::uintptr_t buffer_vtable_rva=0; std::size_t buffer_size=0, element_size=0;
};
struct CountryWriteWatchLayout {
    Routine daily_update;            // holds every candidate's call site; hash-checked, not hooked
    Routine deleting_destructor;     // where the country's size was read; hash-checked, not hooked
    std::uintptr_t country_vtable_rva=0; std::size_t country_size=0;
    const WatchCandidate* candidates=nullptr; std::size_t candidate_count=0;
    const WatchedGlobal* globals=nullptr; std::size_t global_count=0;
    const WatchOwnedList* owned=nullptr; std::size_t owned_count=0;
    WatchThreadScratch thread_scratch{};
};

// Strike craft speed (feature strike_craft_speed; strike_craft_speed.hpp): the per-craft update and the manager
// whose serial loop calls it (hash-checked); the five runs the mid-routine hooks replace, each with its routine;
// where each run resumes (the loop and the exit after the prepare run, the epilogue after the end run, the engine's
// computation or the speed's first use after the serve run, the two sides of the hit run's branch); and the globals
// the routines read: the craft and ship tables and their null objects, the modifier definitions, and the byte the
// hit run tests. tools/strike_craft_speed.py proves every value. Empty when not offered.
struct StrikeCraftSpeedLayout {
    Routine update, manager;
    MidSite prepare, end, serve, check, hit;
    std::uintptr_t loop=0, exit=0, end_resume=0, serve_resume=0, served=0, hit_clear=0, hit_set=0;
    std::uintptr_t craft_table_global_rva=0, null_craft_global_rva=0, ship_table_global_rva=0, null_ship_global_rva=0,
        modifier_defs_global_rva=0, hit_flag_global_rva=0;
};

// Strike craft skip (feature strike_craft_skip; strike_craft_speed.hpp): the strike craft manager (the same routine
// as strike_craft_speed's), and the target lookup and the distance the per-craft update calls (hash-checked); the
// run the mid-routine hook replaces at the manager's loop head; where it resumes (the head's next instruction, and
// the loop's step for a skipped craft); and the update's null target. tools/strike_craft_skip.py proves every value.
// Empty when not offered.
struct StrikeCraftSkipLayout {
    Routine manager, lookup, distance;
    MidSite head;
    std::uintptr_t head_resume=0, next_craft=0;
    std::uintptr_t null_target_global_rva=0;
};

// Strike angle wrap (feature strike_angle_wrap; strike_angle_wrap.hpp): the strike craft pass's per-craft body
// (hash-checked) and the site of its two angle-wrap loops, with their reviewed original bytes. tools/strike_angle_wrap.py
// proves every value. Empty when not offered.
inline constexpr std::size_t strike_angle_wrap_length=70;
struct StrikeAngleWrapLayout {
    Routine body;
    std::uintptr_t site=0;
    std::uint8_t original[strike_angle_wrap_length]{};
};

// Fixed sine (feature fixed_sine; fixed_sine.hpp): the engine's fixed-point sine series (hash-checked); the feature
// writes its body from fixed_sine_offset to its end. tools/fixed_sine.py proves every value. Empty when not offered.
inline constexpr std::size_t fixed_sine_offset=0x1d, fixed_sine_length=435;
struct FixedSineLayout {
    Routine series;
};

// Ship step skip (feature ship_step_skip; ship_step_skip.hpp): the micro update and the per-ship step its loop calls
// (hash-checked); the two runs the mid-routine hooks replace in the loop, each with the micro update; where they
// resume (the loop after the prepare run, the step call and the instruction after it from the serve run); and the
// globals the loop reads: its ship list and count, the fleet table and the null fleet. tools/ship_step_skip.py proves
// every value. Empty when not offered.
struct ShipStepSkipLayout {
    Routine micro, step;
    MidSite prepare, serve;
    std::uintptr_t loop=0, step_call=0, after_step=0;
    std::uintptr_t ship_count_global_rva=0, ship_list_global_rva=0, fleet_table_global_rva=0, null_fleet_global_rva=0;
};

// Tech scan (feature tech_scan, second mask word; tech_scan.hpp): the research alternatives' scan and the
// can-research check it asks per tech (hash-checked); the three runs the mid-routine hooks replace in the scan; where
// they resume (the loop after the fork run; the check's call, its passed path and the loop's next tech from the serve
// run and the check run); the daily refresh's return address after its call of the scan; and the script profiler's
// flag. tools/tech_scan.py proves every value. Empty when not offered.
struct TechScanLayout {
    Routine scan, can_research;
    MidSite fork, serve, check;
    std::uintptr_t fork_resume=0, call=0, passed=0, skipped=0, daily_return=0;
    std::uintptr_t profiler_flag_global_rva=0;
};

// Aura apply skip (feature aura_apply_skip; aura_apply_skip.hpp): the aura dispatcher, the per-fleet apply its serial
// loop calls, the hash the apply runs and the hash's inner routine (hash-checked); the two runs the mid-routine hooks
// replace in the loop, each with the dispatcher; where they resume (the loop after the prepare run, the apply call and
// the instruction after it from the serve run); and the globals the loop reads: its fleet list and count and the slot
// table. tools/aura_apply_skip.py proves every value. Empty when not offered.
struct AuraApplySkipLayout {
    Routine dispatcher, apply, hash, inner;
    MidSite prepare, serve;
    std::uintptr_t loop=0, apply_call=0, after_apply=0;
    std::uintptr_t list_count_global_rva=0, list_global_rva=0, result_table_global_rva=0;
};

// Planet icon resources (feature planet_icon_resources; planet_icon_resources.hpp): the planet icons' update helper
// and the icon's resources routine (hash-checked); the four runs the mid-routine hooks replace, each with its routine;
// where each run resumes (the loop and the exit after the fork run, the loop's next step and the exit after the end
// run, the call or the instruction after it after the serve run, the next call after the check run); and the icon's
// vtable, the planet table, the viewing country's holder and getter, the country table and the tables' allocator
// vtable; then the register the resources routine keeps the viewing country in. tools/planet_icon_resources.py proves
// every value. Empty when not offered.
struct PlanetIconResourcesLayout {
    Routine helper, resources;
    MidSite fork, end, serve, check;
    std::uintptr_t loop=0, exit=0, end_loop=0, call=0, after_call=0, check_resume=0;
    std::uintptr_t entry_vtable_rva=0, planet_table_global_rva=0, viewer_global_rva=0, viewer_getter_rva=0,
        country_table_global_rva=0, table_allocator_vtable_rva=0;
    std::uint32_t viewer_register=0;   // the resources routine's viewing country, as a MidContext index
};

// Galaxy map off-screen skip (feature galaxy_offscreen_skip; galaxy_offscreen.hpp): the system entry's prepare
// (hooked) and update (its stagger run is a mid-routine hook, with the continuation when due and the skip to its
// epilogue), the engine's on-screen routine the camera fields were read from, and the direction and projection routines
// the hook calls (all hash-checked); then what tools/galaxy_offscreen.py reads from them: the refresh byte, the GUI frame
// object global, its field and the frame counter, the system id; the view object global and its camera virtual, the
// camera's position, the entry's world position; the renderer global, its viewport object and the viewport size; and the
// reviewed margin around the viewport. Empty when not offered.
struct GalaxyOffscreenLayout {
    Routine prepare, update, onscreen, direction, projection;
    MidSite run; std::uintptr_t due=0, skip=0;
    std::size_t refresh_offset=0; std::uintptr_t frame_global_rva=0; std::size_t frame_object_offset=0, frame_counter_offset=0,
        system_id_offset=0;
    std::uintptr_t view_global_rva=0; std::size_t camera_slot=0, camera_position_offset=0, entry_position_offset=0;
    std::uintptr_t renderer_global_rva=0; std::size_t viewport_object_offset=0, viewport_size_offset=0;
    std::uint32_t margin_px=0;
};

// Save sections (save_split.hpp): the gamestate writer (hash-checked; its section sites are mid-routine
// hooks), then each section: its key, its run (the site, its length and reviewed bytes) and the register moves the run
// makes before its `call [rax+8]`, and whether the save split may write it on a worker (`parallel`, false until the
// sitting's save watch shows it clean). Then the clone sizes of a writer, a memory file and a blob. Used by the save
// split and by the write watch's `save` choice. tools/save_sections.py proves every value. Empty when not offered.
// An op: kind 1 `mov target, source`, 2 `lea target, [source+displacement]`, 3 `mov target, [source+displacement]`;
// registers by their x64 number, as in MidContext.
struct SaveSectionOp { std::uint8_t kind=0, target=0, source=0; std::int32_t displacement=0; };
constexpr std::size_t save_section_ops=2;
struct SaveSection { const char* key; std::uintptr_t site; std::uint32_t length; std::uint8_t original[16]; SaveSectionOp ops[save_section_ops]; bool parallel; };
struct SaveSectionsLayout {
    Routine writer;
    const SaveSection* sections=nullptr; std::size_t section_count=0;
    std::size_t writer_clone_size=0, file_clone_size=0, blob_clone_size=0;
};

// The game epoch (game_epoch.hpp): the load's key handler and galaxy generation, each detoured at its
// entry by a naked counting hook (hash-checked whole). tools/game_epoch.py proves both. Empty when not offered.
struct GameEpochLayout { Routine load_key; Routine new_game; };

// Spam guard (feature spam_guard, second mask word; spam_guard.hpp): each guarded operation's routines and reviewed
// sites, proven by tools/spam_guard.py. The ethics repair: the routine that holds its call site (hash-checked, not
// hooked), the repair and the recount it calls once per pass (both hooked, both hash-checked), each reviewed call site
// and the return address the hooks compare, the cap define's global, the ethics container's offset in the country, the
// container's list and count, an ethic's cost, the country id, and the repair's own pass limit. Empty when not offered.
struct EthicsRepairLayout {
    Routine caller, entry, pass;
    std::uintptr_t entry_site=0, entry_resume=0, pass_site=0, pass_resume=0, cap_rva=0;
    std::size_t container_offset=0, list_offset=0, count_offset=0, cost_offset=0, country_id_offset=0;
    std::uint32_t pass_limit=0;
};
// The retry loops (tools/spam_loops.py): each loop's routine (hash-checked whole), its control run, where it tries
// again and where it ends, what species_name's lea loads, its kind (SpamLoopKind) and the engine's try limit.
struct SpamLoopLayout {
    MidSite run;
    std::uintptr_t again=0, done=0, lea_target=0;
    std::uint32_t kind=0, bound=0;
};
constexpr std::size_t spam_loop_capacity=4;
struct SpamGuardLayout { EthicsRepairLayout ethics; SpamLoopLayout loops[spam_loop_capacity]; std::size_t loop_count=0; };

// Fleet ceiling (feature fleet_ceiling, second mask word; fleet_ceiling.hpp), proven by tools/fleet_ceiling.py: the
// hooked execute of the command that adds a buildable to a construction queue, the routines that prove the layouts
// (used naval capacity, the max-capacity routine, the ship buildable's queue hook, the naval capacity stat), the
// command's fields, the country registry, a country's used naval capacity, the ship buildable's design path, a ship
// size's naval capacity usage, and the military buildable types' token ids (tokens[6] is the colony ship, never blocked).
constexpr std::size_t fleet_ceiling_token_count=7;
struct FleetCeilingLayout {
    Routine execute, used_naval_proof, max_capacity, ship_queue_hook, naval_stat;
    std::uintptr_t country_registry_rva=0, fallback_country_rva=0;
    std::size_t buildable_offset=0, type_slot=0, country_id_offset=0, country_id_in_country=0, used_naval_offset=0;
    std::size_t embedded_offset=0, design_slot=0, stage_index_offset=0, stages_offset=0, stage_count_offset=0;
    std::size_t stage_stride=0, stage_size_offset=0, size_usage_offset=0;
    std::size_t registry_count_offset=0, registry_entries_offset=0, registry_entry_stride=0, registry_entry_object=0;
    std::uint32_t tokens[fleet_ceiling_token_count]{};
    std::int64_t fixed_point_one=0;
    // The construction items still queued count toward the ceiling: the queue add and its payment routine (hash-checked
    // proofs), the item registry, and an item's id, buildable and paying country.
    Routine queue_add_routine, item_payment;
    std::uintptr_t item_registry_rva=0;
    std::size_t item_id_in_item=0, item_buildable_offset=0, item_country_offset=0;
    // The hook is on the queue add itself, the routine every way of queueing a buildable ends in; a refused buildable
    // is deleted through its slot 0 unless it is the engine's null object at this global.
    std::uintptr_t null_buildable_rva=0;
};

// The resource table memo (feature resource_table_memo, second mask word; resource_table_memo.hpp), proven by
// tools/resource_table_memo.py: the two per-ship table passes, the modifier steps they call and every routine the steps
// reach outside the script profiler (hash-checked), the steps' reviewed return addresses, the globals the steps read,
// and the fields of a category, a rule, a modifier list and a resource vector that the eligibility check reads.
struct ResourceTableMemoLayout {
    Routine upkeep_pass, second_pass, upkeep_step, second_step, upkeep_rule_pass, upkeep_parent_pass, upkeep_add_pass,
        second_rule_pass, second_parent_pass, second_add_pass, apply, category_lookup, rule_lookup, rule_id_lookup,
        modifier_lookup, record_value, record_add, record_parent;
    std::uintptr_t upkeep_return=0, second_return=0;
    std::uintptr_t resource_db=0, modifier_definitions=0, clamp=0, all_categories=0, profiler_flag=0;
    std::size_t category_parent=0, rule_lists=0, rule_list_stride=0, rule_list_count=0, upkeep_kind=0, second_kind=0,
        rule_stride=0, rule_ids=0, rule_id=0, rule_trigger=0, list_ids=0, list_count=0, list_values=0,
        list_value_stride=0, vector_count=0, resource_db_list=0, resource_index=0, valid_slot=0, no_modifier=0,
        category_name=0;
};

// Fleet hibernation (feature fleet_hibernate, second mask word; fleet_hibernate.hpp), proven by tools/fleet_hibernate.py:
// task 101's daily self-update (hooked; the ship daily layout's update), the serial per-ship update and the repair core
// it calls (hooked on that call only), the return address after that call, and fleet movement's own "nothing to move"
// test: the fleet's flag word offset and its bit. The ship and fleet lookups are the ship daily layout's.
struct FleetHibernateLayout {
    Routine update, serial_update, repair; std::uintptr_t repair_return=0;
    std::size_t fleet_flags=0; std::uint32_t fleet_moving_bit=0;
};

// The subsystem clock's phase map (research/Phase Clock.md; tools/phase_map.py): where the clock's spans go. A phase is
// one engine routine (`routine`) and every direct call (E8 rel32) of it in the executable (`sites`, each with its caller
// routine, hash-checked too). A span goes at the routine's entry when no feature detours it (`entry_owner` empty), else
// at each site. `calls_per_day` is a late-game order of magnitude for the clock's overhead budget. `subsystem` is the
// latency budget's subsystem the phase's own time counts toward. Empty when the manifest has no phase map.
struct PhaseSite { std::uintptr_t rva=0; Routine caller; };
struct PhaseEntry {
    const char* name=nullptr; const char* subsystem=nullptr; Routine routine;
    const PhaseSite* sites=nullptr; std::size_t site_count=0;
    const char* entry_owner=nullptr; std::uint32_t calls_per_day=0;
};
struct PhaseMapLayout { const PhaseEntry* phases=nullptr; std::size_t count=0; };

// AI decisions weekly (feature ai_decisions_weekly, second mask word; ai_decisions_weekly.hpp): the interior minister's
// decision planner, the minister's country getter it calls first, and the planner's only call site (the minister's
// call instruction); proven by tools/ai_decisions_weekly.py.
struct AiDecisionsLayout { Routine planner; Routine country_of; std::uintptr_t call_site=0; };

// Fleet prefetch (feature fleet_prefetch, second mask word; fleet_prefetch.hpp): the micro update and the movement
// routine, each holding one redirected call, and the two routines they call there, the per-fleet micro step and the
// movement apply (hash-checked); the two call sites; and the globals the micro update's loop reads: the fleet id
// list and the fleet table. tools/fleet_prefetch.py proves every value. Empty when not offered.
struct FleetPrefetchLayout {
    Routine micro, step, movement, apply;
    std::uintptr_t step_call=0, apply_call=0;
    std::uintptr_t fleet_list_global_rva=0, fleet_table_global_rva=0;
};

// Micro prefetch (feature micro_prefetch, second mask word; micro_prefetch.hpp): the micro update (hash-checked),
// its engagement loop's call of the engagement update and its alive list loop's call of the push, with each call's
// target; and the globals the loops read: the fleet id list, the fleet table and the ship table.
// tools/micro_prefetch.py proves every value. Empty when not offered.
struct MicroPrefetchLayout {
    Routine micro;
    std::uintptr_t engage_call=0, engage_target=0, alive_call=0, alive_target=0;
    std::uintptr_t fleet_list_global_rva=0, fleet_table_global_rva=0, ship_table_global_rva=0;
};

// Combat map lean (feature combat_map_lean, second mask word, on combat_skip_empty; combat_map_lean.hpp): the micro
// update and the map's lookup (both hash-checked), the fifth loop's call of the lookup and of the missile update with
// their targets, and the map object. tools/combat_map_lean.py proves every value. Empty when not offered.
struct CombatMapLeanLayout {
    Routine micro; Routine lookup;
    std::uintptr_t lookup_call=0, lookup_target=0, missile_call=0, missile_target=0, map_global_rva=0;
};

// Daily ship prefetch (feature daily_ship_prefetch, second mask word; daily_ship_prefetch.hpp): the daily update (hash-
// checked), its ship loop's call of the ship's serial update with the call's target, and the ship table the loop reads.
// The fleet table and the fields come from the ship daily, weekly AI and fleet hibernate layouts.
// tools/daily_ship_prefetch.py proves every value. Empty when not offered.
struct DailyShipPrefetchLayout {
    Routine day;
    std::uintptr_t ship_call=0, ship_target=0, ship_table_global_rva=0;
};

// Strike craft prefetch (feature strike_craft_prefetch, second mask word; strike_craft_prefetch.hpp): the strike craft
// pass's task body from its entry through its static's initialisation (hash-checked; it holds the per-item loop), the
// loop's call of the engine's per-item routine with the call's target, and the craft and ship tables the loop reads.
// tools/strike_craft_prefetch.py proves every value. Empty when not offered.
struct StrikeCraftPrefetchLayout {
    Routine loop;
    std::uintptr_t item_call=0, item_target=0, craft_table_global_rva=0, ship_table_global_rva=0;
};

// Hangar refill (feature hangar_refill, second mask word, on ship_step_skip; ship_step_skip.hpp): the hangar update
// the per-ship step calls for every hangar and the capacity it asks (hash-checked), and the step's call of the update.
// tools/hangar_refill.py proves every value. Empty when not offered.
struct HangarRefillLayout {
    Routine update, capacity;
    std::uintptr_t hangar_call=0;
};

// Engine task threads (feature engine_task_threads, second mask word; engine_task_threads.hpp): the job system's
// start-up spawn routine (hooked), the routine it hands the new pool to, which stores it in the pool global, and the
// routine that sets one priority group's worker count (pool, count, group); the normal group's code, its count's offset
// in the pool (what the engine's parallel passes read) and its number of worker slots. Proven by
// tools/engine_task_threads.py. Empty when not offered.
struct EngineTaskThreadsLayout {
    Routine spawn, publish, resize;
    std::uintptr_t pool_global_rva=0;
    std::uint32_t normal_group=0, count_offset=0, capacity=0;
};

// Megastructure placement scores (feature mega_scores, second mask word; mega_scores.hpp): the interior minister's
// placement search, the routine that scores one system and the three routines it asks (all hash-checked); the run
// the fork hook replaces in the search and where it resumes; the scoring routine's three direct calls; and the
// script profiler's flag. Proven by tools/mega_scores.py. Empty when not offered.
struct MegaScoresLayout {
    Routine search, score_system, is_possible, can_queue, ai_weight;
    MidSite fork;
    std::uintptr_t fork_resume=0, possible_call=0, queue_call=0, weight_call=0;
    std::uintptr_t profiler_flag_global_rva=0;
};

// Component weights (feature component_weights, second mask word; component_weights.hpp): the ship designer's
// best-component search, the component weight it calls for each candidate and the engine's parallel-for (all
// hash-checked); the three runs the mid-routine hooks replace in the search; where they resume (the loop after the
// fork run, the weight's call or the instruction after it from the serve run, the loop's next instruction or its
// skip from the check run); and the script profiler's flag. Proven by tools/component_weights.py. Empty when not
// offered.
struct ComponentWeightsLayout {
    Routine best, weight, parallel_for;
    MidSite fork, serve, check;
    std::uintptr_t fork_resume=0, weight_call=0, after_call=0, check_next=0, check_skip=0;
    std::uintptr_t profiler_flag_global_rva=0;
};

// Pass grain (feature pass_grain, second mask word; pass_grain.hpp): the engine's range split and its task wait,
// both hooked at their entry, and the split's call sites whose descriptor goes to code that sizes its tasks by the
// thread count (each a 5-byte call; RVAs of the call). Proven by tools/pass_grain.py. Empty when not offered.
struct PassGrainLayout {
    Routine split, wait;
    const std::uint32_t* sites=nullptr;
    std::size_t site_count=0;
};

struct BuildAdapter {
    const char* id;
    const char* game_label;
    const char* executable_sha256;
    std::uint32_t image_size;
    std::uint32_t image_timestamp;
    std::uint64_t features;     // first mask word (Feature)
    std::uint64_t features2;    // second mask word (Feature2)
    CountryWriteWatchLayout country_write_watch;
    Routine byte_compare;
    Routine string_equal;
    Routine economic_batch;
    std::uintptr_t economic_callback_rva;
    Routine task_context;
    TaskContextLayout task_context_layout;
    Routine modifier_scratch;
    ModifierScratchLayout modifier_scratch_layout;
    Routine resource_scale;
    const TraceTarget* trace_targets;
    const TraceTarget* trace_dependencies;
    std::size_t trace_target_count;
    std::size_t trace_dependency_count;
    TraceFlushLayout trace_flush;
    MultiplayerGuard multiplayer;
    const DefineTuning* defines;
    std::size_t define_count;
    DefineReaders define_readers;
    const FleetTraceTarget* fleet_traces;
    std::size_t fleet_trace_count;
    WeeklyAiLayout weekly_ai;
    const CodePatch* code_patches;
    std::size_t code_patch_count;
    RenderCapLayout render_cap;
    WeeklyJobsLayout weekly_jobs;
    ResearchCadenceLayout research_cadence;
    CombatSkipEmptyLayout combat_skip_empty;
    FleetPowerCacheLayout fleet_power_cache;
    MegaAffordLayout mega_afford_cache;
    SaveWriterLayout save_writer;
    TickBatchLayout tick_batch;
    FleetUpgradeCacheLayout fleet_upgrade_cache;
    ReinforceThrottleLayout fleet_reinforce_throttle;
    SaveFormatLayout save_format;
    HeapSwapLayout mimalloc_heap;
    TooltipCacheLayout tooltip_cache;
    CursorPathCacheLayout cursor_path_cache;
    CascadeGateLayout modifier_cascade_gate;
    ColonyBatchLayout colony_monthly_batch;
    ShipDailyLayout ship_daily;
    FlagScanLayout flag_scan;
    AiWeightLayout ai_weight_cache;
    LogisticsCacheLayout logistics_class_cache;
    PathCacheLayout path_cache;
    AiUpdateCachesLayout ai_update_caches;
    AiMidFixesLayout ai_mid_fixes;
    AiBuildPlanLayout ai_build_plan;
    NumericFixesLayout numeric_fixes;
    PulseSpreadLayout pulse_spread;
    ThreatCacheLayout ai_threat_day_cache;
    GalaxyOffscreenLayout galaxy_offscreen;
    ScriptedTriggerLayout scripted_trigger_cache;
    SaveSectionsLayout save_sections;
    GameEpochLayout game_epoch;
    SpamGuardLayout spam_guard;
    // Since 4.6.1 the economic container pass skips an item whose id is not live in the engine's id table (a global
    // array pointer and its count); 0 on builds without the check.
    struct { std::uintptr_t id_table_rva=0, id_count_rva=0; } economic_id_check;
    // Script watch (feature script_watch, second mask word; script_watch.hpp): the engine's event trigger and event run
    // routines, and where each finds the event's id string from its `this`; proven by tools/script_watch.py.
    // Then the name offsets of the objects its sampler names: a scripted trigger's call site and an on_action.
    struct { Routine event_trigger, event_run; std::ptrdiff_t trigger_name_offset=0, run_name_offset=0;
             std::ptrdiff_t scripted_trigger_name_offset=0, on_action_name_offset=0; } script_watch;
    FleetCeilingLayout fleet_ceiling;
    FleetHibernateLayout fleet_hibernate;
    // Map end guard (feature map_end_guard, second mask word; map_end_guard.hpp): the engine task that merges per-object
    // id sets, and the offsets it walks them by; proven by tools/map_end_guard.py.
    struct { Routine merge_task; struct { std::ptrdiff_t context=0, head=0, chain=0, stride=0, slots=0, mask=0, extra=0; } layout; }
        map_end_guard;
    IsqrtLayout isqrt_exact;
    AssetReadAheadLayout asset_read_ahead;
    // Modifier value lookups (feature modifier_scan, second mask word; modifier_scan.hpp): proven by
    // tools/modifier_scan.py against the reviewed listings.
    ModifierScanLayout modifier_scan;
    // Resource table memo (feature resource_table_memo, second mask word; resource_table_memo.hpp).
    ResourceTableMemoLayout resource_table_memo;
    // Strike craft speed (feature strike_craft_speed, second mask word; strike_craft_speed.hpp).
    StrikeCraftSpeedLayout strike_craft_speed;
    // Ship step skip (feature ship_step_skip, second mask word; ship_step_skip.hpp).
    ShipStepSkipLayout ship_step_skip;
    // Aura apply skip (feature aura_apply_skip, second mask word; aura_apply_skip.hpp).
    AuraApplySkipLayout aura_apply_skip;
    // Planet icon resources (feature planet_icon_resources, second mask word; planet_icon_resources.hpp).
    PlanetIconResourcesLayout planet_icon_resources;
    // The subsystem clock's phase map (PhaseMapLayout above).
    PhaseMapLayout phase_map;
    // Tech scan (TechScanLayout above).
    TechScanLayout tech_scan;
    // AI decisions weekly (AiDecisionsLayout above).
    AiDecisionsLayout ai_decisions_weekly;
    // Hangar refill (HangarRefillLayout above).
    HangarRefillLayout hangar_refill;
    // Engine task threads (EngineTaskThreadsLayout above).
    EngineTaskThreadsLayout engine_task_threads;
    // Megastructure placement scores (MegaScoresLayout above).
    MegaScoresLayout mega_scores;
    // Component weights (ComponentWeightsLayout above).
    ComponentWeightsLayout component_weights;
    // Pass grain (PassGrainLayout above).
    PassGrainLayout pass_grain;
    // Strike craft skip (feature strike_craft_skip, second mask word; strike_craft_speed.hpp).
    StrikeCraftSkipLayout strike_craft_skip;
    // Strike angle wrap (feature strike_angle_wrap, second mask word; strike_angle_wrap.hpp).
    StrikeAngleWrapLayout strike_angle_wrap;
    // Fixed sine (feature fixed_sine, second mask word; fixed_sine.hpp).
    FixedSineLayout fixed_sine;
    // Fleet prefetch (FleetPrefetchLayout above).
    FleetPrefetchLayout fleet_prefetch;
    // Micro prefetch (MicroPrefetchLayout above).
    MicroPrefetchLayout micro_prefetch;
    // Combat map lean (CombatMapLeanLayout above).
    CombatMapLeanLayout combat_map_lean;
    // Daily ship prefetch (DailyShipPrefetchLayout above).
    DailyShipPrefetchLayout daily_ship_prefetch;
    // Strike craft prefetch (StrikeCraftPrefetchLayout above).
    StrikeCraftPrefetchLayout strike_craft_prefetch;
    // The stable release's fixed feature set for this build (the manifest's `stable` list; both words zero when the
    // build has none): what SMT_InitializeStable starts, with no settings file. Last, after every feature's layout.
    std::uint64_t stable_features=0, stable_features2=0;
};

// The adapter for this exact executable hash, or nullptr: unknown builds are left untouched.
const BuildAdapter* find_build(const char* executable_sha256) noexcept;
// The adapter with this build id, or nullptr.
const BuildAdapter* find_build_id(const char* id) noexcept;
// Every supported build's stable set together: what a start report lists on a build no manifest covers.
FeatureSet release_feature_set() noexcept;
// The stable start's refusal before it starts anything (SMT_InitializeStable): an unknown build, or one whose manifest
// fixes no stable set (a game version without a stable release), is unsupported_build, so the player's warning says the
// game version is not supported. ok means the stable start goes on.
constexpr std::uint32_t stable_start_refusal(const BuildAdapter* build) noexcept {
    return !build || (!build->stable_features && !build->stable_features2) ? unsupported_build : ok;
}
// True when `code` holds exactly the reviewed routine. Identical routines can recur
// across builds, so a fixture is bound to a build by name, then checked with this.
bool routine_matches(const Routine& routine,const void* code,std::size_t available) noexcept;
// Requested bits the build does not support; zero means every requested feature is available.
constexpr std::uint64_t unavailable_features(const BuildAdapter& build,std::uint64_t requested) noexcept {
    return requested & ~build.features;
}
// Both mask words: what the build offers, and the requested features of either word it does not.
constexpr FeatureSet offered_features(const BuildAdapter& build) noexcept { return {build.features,build.features2}; }
constexpr FeatureSet unavailable_features(const BuildAdapter& build,FeatureSet requested) noexcept {
    return requested & ~offered_features(build);
}
}
