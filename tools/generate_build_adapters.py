"""Generate the C++ build adapters from the reviewed manifests in research/builds/. Static only.

Each manifest is written by hand; this generator validates it and copies it into C++. A feature is
compiled in as available only when its manifest state is one of the qualified states below. The generator
never approves an address: discovery tools write reports, never manifests.

    python tools/generate_build_adapters.py          writes src/adapters/<build-id>/adapter.generated.hpp
                                                     and src/adapters/build_adapters.generated.hpp
"""
import json
import re
import struct
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
BUILDS = ROOT / 'research' / 'builds'
ADAPTERS = ROOT / 'src' / 'adapters'
QUALIFIED = ('contract reviewed', 'standalone passed', 'runtime passed', 'performance accepted')
STATES = QUALIFIED + ('discovered', 'disabled')
FEATURES = dict(byte_compare=1, string_equal=2, economic_batch=4, task_context=8, task_trace=16,
                modifier_scratch=32, resource_scale=64, define_tuning=32768, fleet_trace=2048,
                weekly_ai=65536, fleet_parallel_grain=4096, combat_no_copy=8192,
                render_cap=16384, weekly_jobs=131072, research_cadence=256,
                combat_skip_empty=262144, fleet_power_cache=2**23,
                mega_afford_cache=2**27, save_fast_writer=2**19, tick_batch=2**28, fleet_upgrade_cache=2**24, fleet_reinforce_throttle=2**25, save_fast_format=2**21, modifier_cascade_gate=2**22, colony_monthly_batch=2**33, flag_simd=2**36, ai_weight_cache=2**38, rule_cache=2**34,
                mimalloc_heap=2**48, tooltip_cache=2**26, cursor_path_cache=2**40, ship_exp_idle=2**41, ai_ship_regen_weekly=2**42, ai_war_distance=2**49, ai_survey_monthly=2**50, modifier_coalesce=2**51, ai_unmet_monthly=2**55, ai_colony_ships=2**52, ai_construction_ships=2**53, ai_boss_threat_floor=2**54, ai_opportunist_wars=2**60, ai_war_plan_check=2**61, logistics_class_cache=2**43, path_day_cache=2**44, cursor_eta_throttle=2**45, ai_build_plan_keep=2**62, ai_build_plan_skip=2**63)
# The feature mask is two 64-bit words (smt_api.hpp: Feature, then Feature2). Here it is one integer: a feature of the
# second word is its bit shifted up by WORD_BITS. A manifest writes such a feature as its bit within the word plus
# "word": 2, so no JSON reader meets an integer above 64 bits.
WORD_BITS = 64
WORD_MASK = 2**WORD_BITS - 1
FEATURE_MASK_BITS = 2 * WORD_BITS
SECOND_WORD_FEATURES = dict(country_write_watch=2**0, numeric_resource_amount=2**42, pulse_spread=2**43, ai_threat_day_cache=2**44, galaxy_offscreen_skip=2**21, scripted_trigger_cache=2**45, path_keep_days=2**22, save_split=2**46, war_front_cadence=2**47, route_line_throttle=2**23, freed_block_guard=2**25, spam_guard=2**26, script_watch=2**28, fleet_ceiling=2**27, fleet_hibernate=2**29, map_end_guard=2**30, isqrt_exact=2**33, asset_read_ahead=2**34, modifier_scan=2**35, resource_table_memo=2**36, phase_clock=2**48, ai_decisions_weekly=2**49, strike_craft_speed=2**50, planet_icon_resources=2**51, ship_step_skip=2**52, aura_apply_skip=2**53, engine_task_threads=2**54, offload_lean=2**61, mega_scores=2**9, component_weights=2**58, pass_grain=2**56, strike_craft_skip=2**55, strike_angle_wrap=2**63, fixed_sine=2**7, fleet_prefetch=2**57, tech_scan=2**59, hangar_refill=2**60, micro_prefetch=2**62, combat_map_lean=2**40, daily_ship_prefetch=2**41, strike_craft_prefetch=2**38)
if set(SECOND_WORD_FEATURES) & set(FEATURES):
    raise SystemExit('SECOND_WORD_FEATURES: a name already used in the first word')
FEATURES.update({name: bit << WORD_BITS for name, bit in SECOND_WORD_FEATURES.items()})
if len(set(FEATURES.values())) != len(FEATURES) or any(
        bit <= 0 or bit & (bit - 1) or bit >= 2**FEATURE_MASK_BITS for bit in FEATURES.values()):
    raise SystemExit(f'FEATURES: each feature must be one distinct bit below 2**{FEATURE_MASK_BITS}')
# Bits of features that were cut (smt_api.hpp, retired_features): no feature may take one again. A second-word bit is
# shifted up by WORD_BITS, as in FEATURES.
RETIRED = dict(ships_monthly=2**6 << WORD_BITS, piece_detection=2**5 << WORD_BITS, piece_diplomacy=2**4 << WORD_BITS, piece_projects=2**3 << WORD_BITS, piece_research=2**2 << WORD_BITS, research_split=2**1 << WORD_BITS, lod_cold_regions=2**31 << WORD_BITS, pool_wake_tree=2**39 << WORD_BITS, combat_capture=2**32 << WORD_BITS, ai_item_order=2**8 << WORD_BITS, fleet_intel_cache=2**29, income_target_rounds=2**30, pop_jobs_single_pass=2**20, alloc_cache=2**32, pop_jobs_node_batch=2**35, flag_expiry_skip=2**37, opinion_cache=2**39, frame_day_batch=2**24 << WORD_BITS)
if set(RETIRED) & set(FEATURES) or set(RETIRED.values()) & set(FEATURES.values()):
    raise SystemExit('RETIRED: a cut feature is listed again, or its bit is taken')
# Routines each feature hooks or validates before any code is modified.
NEEDS = dict(byte_compare=['byte_compare'], string_equal=['byte_compare', 'string_equal'],
             economic_batch=['economic_container_pass'], task_context=['task_context_getter'],
             task_trace=['economic_container_pass'], modifier_scratch=['modifier_scratch_getter'],
             resource_scale=['resource_scale'], define_tuning=[], fleet_trace=[], weekly_ai=[], strike_craft_speed=[], planet_icon_resources=[], ship_step_skip=[], aura_apply_skip=[],
             fleet_parallel_grain=[], combat_no_copy=[], render_cap=[], weekly_jobs=[], research_cadence=[],
             combat_skip_empty=[], fleet_power_cache=[],
             mega_afford_cache=[], save_fast_writer=[], tick_batch=[], fleet_upgrade_cache=[], fleet_reinforce_throttle=[], save_fast_format=[], modifier_cascade_gate=[], colony_monthly_batch=[], flag_simd=[], ai_weight_cache=[], rule_cache=[], mimalloc_heap=[], tooltip_cache=[], cursor_path_cache=[], ship_exp_idle=[], ai_ship_regen_weekly=[], ai_war_distance=[], ai_survey_monthly=[], modifier_coalesce=[], ai_unmet_monthly=[], ai_colony_ships=[], ai_construction_ships=[], ai_boss_threat_floor=[], ai_opportunist_wars=[], ai_war_plan_check=[], logistics_class_cache=[], path_day_cache=[], cursor_eta_throttle=[], ai_build_plan_keep=[], ai_build_plan_skip=[])
ROUTINES = ('byte_compare', 'string_equal', 'economic_container_pass', 'task_context_getter',
            'modifier_scratch_getter', 'resource_scale', 'multiplayer_flag')
# Build-level guard, not a feature: the engine's own is_multiplayer evaluator. Parallel features (bit 128 and up)
# are available only on a build that has it, because the DLL refuses parallel work in a multiplayer session.
GUARD = 'multiplayer_flag'
PARALLEL_FEATURES_FROM = 128
# Features at or above PARALLEL_FEATURES_FROM that split no work, so they need no multiplayer guard.
SERIAL_FEATURES = ('define_tuning', 'fleet_trace', 'render_cap', 'combat_skip_empty', 'fleet_power_cache',
                   'mega_afford_cache', 'save_fast_writer', 'tick_batch', 'fleet_upgrade_cache', 'fleet_reinforce_throttle', 'save_fast_format', 'modifier_cascade_gate', 'colony_monthly_batch', 'flag_simd', 'ai_weight_cache', 'rule_cache',
                   'mimalloc_heap', 'tooltip_cache', 'cursor_path_cache', 'ship_exp_idle', 'ai_war_distance', 'ai_survey_monthly', 'modifier_coalesce', 'logistics_class_cache', 'path_day_cache', 'cursor_eta_throttle', 'ai_build_plan_keep', 'ai_build_plan_skip')
# The second word's features: none needs a routine of the shared list.
NEEDS.update({name: [] for name in SECOND_WORD_FEATURES})
SERIAL_FEATURES += tuple(SECOND_WORD_FEATURES)
# The save split writes save sections on worker threads, so it needs the multiplayer guard.
SERIAL_FEATURES = tuple(name for name in SERIAL_FEATURES if name != 'save_split')
# Code patches: features whose only effect is a reviewed in-place patch (src/code_patch.hpp).
CODE_PATCH_FEATURES = ('fleet_parallel_grain', 'combat_no_copy', 'ai_war_distance', 'ai_survey_monthly')
CODE_PATCH_MAX_BYTES = 16
DEFINE_KINDS = ('int32', 'fixed64')
# mimalloc heap: the static C runtime's heap routines, in HeapSwapLayout's order.
HEAP_ROUTINES = ('malloc_base', 'calloc_base', 'realloc_base', 'free_base', 'msize_base')
# The engine's shared scripted trigger instance builder and the cache's release, after crt_heap.
INSTANCE_ROUTINES = ('instance_build', 'instance_release')
TRACE_IDS = (1, 2, 3, 4, 5, 6, 7)
RANGE_TRACE_ID = 6
# Fleet trace: ids 101.. in order, at most FLEET_TRACE_CAPACITY (src/fleet_trace.hpp), one-argument kernels.
FLEET_TRACE_FIRST_ID = 101
FLEET_TRACE_CAPACITY = 16
FLEET_TRACE_ABIS = ('state', 'callable')


def hexnum(value, what):
    if not isinstance(value, str) or not re.fullmatch(r'0x[0-9a-f]+', value):
        raise SystemExit(f'{what}: expected a lowercase hex string, found {value!r}')
    return int(value, 16)


def check_routine(name, routine):
    hexnum(routine['rva'], f'{name}.rva')
    if not isinstance(routine['size'], int) or routine['size'] <= 0:
        raise SystemExit(f'{name}.size must be a positive integer')
    if not re.fullmatch(r'[0-9a-f]{64}', routine['sha256']):
        raise SystemExit(f'{name}.sha256 must be 64 lowercase hex characters')
    for external in routine['externals']:
        if external['kind'] not in ('call', 'jump', 'rip', 'gs', 'fs'):
            raise SystemExit(f'{name}: unknown external kind {external["kind"]!r}')
        if hexnum(external['offset'], f'{name} external offset') >= routine['size']:
            raise SystemExit(f'{name}: external offset outside the routine')
        hexnum(external['target'], f'{name} external target')


def check_defines(build, defines):
    """Tuned defines: each has a 29-byte registration thunk, an aligned global, a kind and two distinct values."""
    for kind in DEFINE_KINDS:
        check_routine(f'{build}.defines.readers.{kind}', dict(defines['readers'][kind], externals=[]))
    names, globals_ = set(), set()
    for value in defines['values']:
        what = f'{build}.defines.{value["name"]}'
        if not re.fullmatch(r'[A-Z][A-Z0-9_]*', value['name']) or not re.fullmatch(r'N[A-Za-z]+', value['section']):
            raise SystemExit(f'{what}: name and section must be engine define identifiers')
        check_routine(f'{what}.thunk', dict(value['thunk'], externals=[]))
        if value['thunk']['size'] != 29:
            raise SystemExit(f'{what}: a registration thunk is 29 bytes')
        if value['kind'] not in DEFINE_KINDS:
            raise SystemExit(f'{what}: kind must be one of {DEFINE_KINDS}')
        global_rva = hexnum(value['global_rva'], f'{what}.global_rva')
        if global_rva % (4 if value['kind'] == 'int32' else 8):
            raise SystemExit(f'{what}: global must be naturally aligned')
        limit = 2**31 if value['kind'] == 'int32' else 2**63
        for field in ('vanilla', 'tuned'):
            if not isinstance(value[field], int) or not -limit <= value[field] < limit:
                raise SystemExit(f'{what}.{field} must be an integer that fits the kind')
        if value['vanilla'] == value['tuned']:
            raise SystemExit(f'{what}: tuned value equals vanilla')
        if value['name'] in names or global_rva in globals_:
            raise SystemExit(f'{what}: duplicate define or global')
        names.add(value['name'])
        globals_.add(global_rva)


# Weekly AI: reviewed routines and the fields the gate reads; tools/extract_weekly_ai_fixtures.py checks
# the same fields against the instructions.
WEEKLY_AI_ROUTINES = ('planner', 'country_update', 'date_helpers', 'is_ai_evaluator', 'country_ai_constructor',
                      'at_war_evaluator')
WEEKLY_AI_RVAS = ('day_of_week_rva', 'absolute_day_rva', 'game_state_global_rva', 'country_registry_global_rva',
                  'country_ai_vtable_rva')
WEEKLY_AI_OFFSETS = ('date_offset', 'registry_entries_offset', 'registry_count_offset', 'registry_entry_object_offset',
                     'country_id_offset', 'human_players_offset', 'ai_country_offset', 'at_war_offset')


def check_weekly_ai(build, weekly):
    for name in WEEKLY_AI_ROUTINES:
        check_routine(f'{build}.weekly_ai.{name}', weekly[name])
    for key in WEEKLY_AI_RVAS + WEEKLY_AI_OFFSETS:
        hexnum(weekly[key], f'{build}.weekly_ai.{key}')
    for key in ('date_epoch', 'hours_per_day', 'registry_entry_stride', 'cadence_days'):
        if not isinstance(weekly[key], int) or not 0 < weekly[key] < 2**31:
            raise SystemExit(f'{build}.weekly_ai.{key} must be a positive integer')
    if not 2 <= weekly['cadence_days'] <= 30:
        raise SystemExit(f'{build}.weekly_ai.cadence_days must be 2 to 30 days')
    planner = weekly['planner']['rva']
    if [e['target'] for e in weekly['country_update']['externals'] if e['kind'] == 'jump'] != [planner]:
        raise SystemExit(f'{build}.weekly_ai: the country update must tail-call the planner')
    # The planner's week, month and year counters (tools/ai_cadence.py): the hook runs them on a held day.
    counters = weekly.get('planner_counters')
    if not isinstance(counters, list) or [c.get('reset') for c in counters] != [7, 30, 360]:
        raise SystemExit(f'{build}.weekly_ai.planner_counters must list the week, month and year counters (7, 30, 360)')
    for i, c in enumerate(counters):
        hexnum(c['offset'], f'{build}.weekly_ai.planner_counters[{i}].offset')
        hexnum(c['slot'], f'{build}.weekly_ai.planner_counters[{i}].slot')
        if int(c['offset'], 16) % 4 or int(c['slot'], 16) % 8:
            raise SystemExit(f'{build}.weekly_ai.planner_counters[{i}]: a dword field and a vtable slot')
    for name in ('relation_flags', 'relation_lookup', 'has_communications'):
        check_routine(f'{build}.weekly_ai.{name}', weekly[name])
    if [e['target'] for e in weekly['has_communications']['externals'] if e['kind'] == 'call'][-1:] != [weekly['relation_flags']['rva']]:
        raise SystemExit(f'{build}.weekly_ai: has_communications must call relation_flags')
    if not isinstance(weekly.get('communications_bit'), int) or not 0 <= weekly['communications_bit'] < 32:
        raise SystemExit(f'{build}.weekly_ai.communications_bit must be a bit of a dword')
    if not isinstance(weekly.get('unmet_cadence_days'), int) or not weekly['cadence_days'] < weekly['unmet_cadence_days'] <= 60:
        raise SystemExit(f'{build}.weekly_ai.unmet_cadence_days must be longer than cadence_days, at most 60')


def weekly_ai_literal(manifest, mask):
    if not mask & FEATURES['weekly_ai']:
        return '{}'
    w = manifest['weekly_ai']
    routine = lambda r: f'{{{r["rva"]},{r["size"]},"{r["sha256"]}"}}'
    return ('{' + ','.join([routine(w['planner']), routine(w['country_update']), routine(w['date_helpers']),
                            w['day_of_week_rva'], w['absolute_day_rva'], w['game_state_global_rva'], w['date_offset'],
                            str(w['date_epoch']), str(w['hours_per_day']), w['country_registry_global_rva'],
                            w['registry_entries_offset'], w['registry_count_offset'], str(w['registry_entry_stride']),
                            w['registry_entry_object_offset'], w['country_id_offset'], w['human_players_offset'],
                            w['ai_country_offset'], w['country_ai_vtable_rva'], str(w['cadence_days']),
                            routine(w['at_war_evaluator']), w['at_war_offset'],
                            '{' + ','.join(f'{{{c["offset"]},{c["reset"]},{c["slot"]}}}' for c in w['planner_counters']) + '}',
                            routine(w['relation_flags']), routine(w['has_communications']), str(w['communications_bit']),
                            str(w['unmet_cadence_days'])]) + '}')


# Weekly jobs: the daily job pass the DLL filters, the driver it calls, the host resolver, and the fields
# from a colony id to its owner; tools/extract_weekly_ai_fixtures.py checks them against the instructions.
WEEKLY_JOBS_ROUTINES = ('daily_jobs', 'job_driver', 'host_resolver')
WEEKLY_JOBS_OFFSETS = ('manager_ids_offset', 'manager_count_offset', 'colony_id_offset', 'colony_host_offset',
                       'owner_slot_offset')
WEEKLY_JOBS_STAND_IN = 0x40  # WeeklyJobsLayout::stand_in_size


def check_weekly_jobs(build, jobs, manifest):
    if 'weekly_ai' not in manifest:
        raise SystemExit(f'{build}.weekly_jobs: needs the weekly_ai section (its predicate and registry layout)')
    for name in WEEKLY_JOBS_ROUTINES:
        check_routine(f'{build}.weekly_jobs.{name}', jobs[name])
    for key in WEEKLY_JOBS_OFFSETS + ('colony_registry_global_rva',):
        hexnum(jobs[key], f'{build}.weekly_jobs.{key}')
    ids, count = hexnum(jobs['manager_ids_offset'], 'ids'), hexnum(jobs['manager_count_offset'], 'count')
    if ids % 8 or count % 4 or ids + 8 > WEEKLY_JOBS_STAND_IN or count + 4 > WEEKLY_JOBS_STAND_IN or ids < count + 4 and count < ids + 8:
        raise SystemExit(f'{build}.weekly_jobs: the id list and count must be aligned, apart, and fit the stand-in')
    if hexnum(jobs['owner_slot_offset'], 'owner_slot_offset') % 8:
        raise SystemExit(f'{build}.weekly_jobs: the owner getter is an 8-byte vtable slot')
    if len(jobs['hosts']) != 2:
        raise SystemExit(f'{build}.weekly_jobs: two host registries (type 0, every other type)')
    for i, host in enumerate(jobs['hosts']):
        for key in ('registry_global_rva', 'id_offset', 'interface_offset'):
            hexnum(host[key], f'{build}.weekly_jobs.hosts[{i}].{key}')
    calls = {e['target'] for e in jobs['daily_jobs']['externals'] if e['kind'] in ('call', 'jump')}
    if calls != {jobs['job_driver']['rva']}:
        raise SystemExit(f'{build}.weekly_jobs: the daily pass must call the job driver and nothing else')


def weekly_jobs_literal(manifest, mask):
    if not mask & FEATURES['weekly_jobs']:
        return '{}'
    j = manifest['weekly_jobs']
    routine = lambda r: f'{{{r["rva"]},{r["size"]},"{r["sha256"]}"}}'
    host = lambda h: f'{{{h["registry_global_rva"]},{h["id_offset"]},{h["interface_offset"]}}}'
    return ('{' + ','.join([routine(j['daily_jobs']), routine(j['job_driver']), routine(j['host_resolver']),
                            j['manager_ids_offset'], j['manager_count_offset'], j['colony_registry_global_rva'],
                            j['colony_id_offset'], j['colony_host_offset'],
                            '{' + ','.join(host(h) for h in j['hosts']) + '}', j['owner_slot_offset']]) + '}')


# Research cadence: the modifier routine the DLL caches, its daily caller chain and the two offsets that tie
# a research status to its country; tools/verify_research_cadence.py checks them against the instructions.
RESEARCH_CADENCE_ROUTINES = ('modifier', 'gain', 'daily_update')


def check_research_cadence(build, research, manifest, mask):
    if not mask & FEATURES['weekly_ai']:
        raise SystemExit(f'{build}.research_cadence: needs weekly AI qualified (its predicate, date and country fields)')
    for name in RESEARCH_CADENCE_ROUTINES:
        check_routine(f'{build}.research_cadence.{name}', research[name])
    if len({research[name]['rva'] for name in RESEARCH_CADENCE_ROUTINES}) != len(RESEARCH_CADENCE_ROUTINES):
        raise SystemExit(f'{build}.research_cadence: the three routines must differ')
    owner = hexnum(research['owner_offset'], f'{build}.research_cadence.owner_offset')
    status = hexnum(research['status_offset'], f'{build}.research_cadence.status_offset')
    if owner % 8 or status % 8 or not status:
        raise SystemExit(f'{build}.research_cadence: the owner pointer and the embedded status must be 8-byte aligned')
    if research['categories'] != 3:
        raise SystemExit(f'{build}.research_cadence: the DLL keeps three research categories')
    calls = lambda name, target: [e for e in research[name]['externals'] if e['kind'] == 'call' and e['target'] == target]
    if len(calls('gain', research['modifier']['rva'])) != 1 or \
            len(calls('daily_update', research['gain']['rva'])) != research['categories']:
        raise SystemExit(f'{build}.research_cadence: the daily update must call the gain routine once per category, '
                         'and the gain routine the modifier once')
    for key in ('array_new_rva', 'country_call_rva'):
        hexnum(research['evidence'][key], f'{build}.research_cadence.evidence.{key}')
    # The research day: the daily update calls the gain routine only when the day count modulo month_days is
    # research_day (tools/verify_research_cadence.py reads both from its instructions). A month divides the 360-day year.
    month, day = research.get('month_days'), research.get('research_day')
    if not (isinstance(month, int) and isinstance(day, int) and 0 < month and 360 % month == 0 and 0 <= day < month):
        raise SystemExit(f'{build}.research_cadence: month_days (dividing 360) and research_day below it are required')


# Country write watch (second-word feature country_write_watch): the candidates of the country daily update,
# the country class and the watched globals; tools/country_write_watch.py checks them against the instructions.
WATCH_CANDIDATE_CAPACITY = 8   # watch_candidate_capacity (src/build_adapter.hpp); StartConfig::write_watch has 8 bits
WATCH_RESERVED_NAMES = ('reads',)  # the injector's own word beside the candidate names


def check_country_write_watch(build, watch, mask):
    what = f'{build}.country_write_watch'
    if not mask & FEATURES['weekly_ai']:
        raise SystemExit(f'{what}: needs weekly AI qualified (the country registry and the country id)')
    for name in ('daily_update', 'deleting_destructor'):
        check_routine(f'{what}.{name}', dict(watch[name], externals=[]))
    daily = int(watch['daily_update']['rva'], 16)
    daily_end = daily + watch['daily_update']['size']
    size = hexnum(watch['country_size'], f'{what}.country_size')
    hexnum(watch['country_vtable_rva'], f'{what}.country_vtable_rva')
    if size < 0x1000 or size % 8:
        raise SystemExit(f'{what}.country_size must be a multiple of 8, at least a page')
    candidates = watch['candidates']
    if not 0 < len(candidates) <= WATCH_CANDIDATE_CAPACITY:
        raise SystemExit(f'{what}: 1 to {WATCH_CANDIDATE_CAPACITY} candidates')
    for c in candidates:
        check_routine(f'{what}.{c["name"]}', dict(c, externals=[]))
        if not re.fullmatch(r'[a-z][a-z_]*', c['name']) or c['name'] in WATCH_RESERVED_NAMES:
            raise SystemExit(f'{what}: candidate name {c["name"]!r} must be a lowercase word, not one of {WATCH_RESERVED_NAMES}')
        offset = hexnum(c['country_offset'], f'{what}.{c["name"]}.country_offset')
        if offset % 8 or offset >= size:
            raise SystemExit(f'{what}.{c["name"]}.country_offset must be 8-byte aligned and inside the country')
        if not daily <= hexnum(c['call_site_rva'], f'{what}.{c["name"]}.call_site_rva') < daily_end:
            raise SystemExit(f'{what}.{c["name"]}: the call site must be inside the daily update')
    if len({c['name'] for c in candidates}) != len(candidates) or len({c['rva'] for c in candidates}) != len(candidates):
        raise SystemExit(f'{what}: candidate names and routines must differ')
    for g in watch['globals']:
        if not re.fullmatch(r'[a-z][a-z0-9_]*', g['name']) or not isinstance(g['pointer'], bool):
            raise SystemExit(f'{what}: global {g["name"]!r} needs a lowercase name and a boolean `pointer`')
        hexnum(g['rva'], f'{what}.{g["name"]}.rva')
        if not 0 < hexnum(g['size'], f'{what}.{g["name"]}.size') <= 0x100000:
            raise SystemExit(f'{what}.{g["name"]}.size must be 1 byte to 1 MB')
        if g['pointer'] and int(g['rva'], 16) % 8:
            raise SystemExit(f'{what}.{g["name"]}: a pointer global must be 8-byte aligned')
    if len({g['name'] for g in watch['globals']}) != len(watch['globals']):
        raise SystemExit(f'{what}: global names must differ')
    for key in ('sized_delete_rva', 'destructor_rva'):
        hexnum(watch['evidence'][key], f'{what}.evidence.{key}')
    names = [c['name'] for c in candidates]
    for o in watch.get('owned_lists', []):
        where = f'{what}.owned_lists.{o.get("name")}'
        if not re.fullmatch(r'[a-z][a-z_]*', o.get('name', '')) or o.get('candidate') not in names:
            raise SystemExit(f'{where}: needs a lowercase name and one of the candidates')
        check_routine(f'{where}.deleting_destructor', dict(o['deleting_destructor'], externals=[]))
        for key in ('list_offset', 'count_offset', 'vtable_rva', 'object_size'):
            hexnum(o[key], f'{where}.{key}')
        if not 0 < int(o['object_size'], 16) <= 0x100000:
            raise SystemExit(f'{where}.object_size must be 1 byte to 1 MB')
        registry = o.get('registry')
        if registry is not None:
            for key in ('global_rva', 'entries_offset', 'count_offset', 'entry_stride', 'entry_object_offset', 'object_id_offset', 'index_mask'):
                hexnum(registry[key], f'{where}.registry.{key}')
            if not int(registry['entry_stride'], 16) or int(registry['global_rva'], 16) % 8:
                raise SystemExit(f'{where}.registry: needs a stride and an 8-byte aligned global')
    if len({o['name'] for o in watch.get('owned_lists', [])}) != len(watch.get('owned_lists', [])):
        raise SystemExit(f'{what}: owned list names must differ')
    scratch = watch.get('thread_scratch')
    if scratch is not None:
        for name in ('initializer', 'acquire', 'release', 'user', 'operator_new'):
            check_routine(f'{what}.thread_scratch.{name}', dict(scratch[name], externals=[]))
        for key in ('tls_slot_offset', 'tls_guard_offset', 'pool_size', 'buffer_vtable_rva', 'buffer_size', 'element_size'):
            hexnum(scratch[key], f'{what}.thread_scratch.{key}')
        if int(scratch['pool_size'], 16) % 0x18 or not int(scratch['element_size'], 16):
            raise SystemExit(f'{what}.thread_scratch: the pool holds whole 0x18-byte vectors, and elements have a size')


def country_write_watch_literal(ident, manifest, mask, lines):
    if not mask & FEATURES['country_write_watch']:
        return '{}'
    w = manifest['country_write_watch']
    routine = lambda x: f'{{{x["rva"]},{x["size"]},"{x["sha256"]}"}}'
    lines.append(f'inline constexpr WatchCandidate {ident}_watch_candidates[]={{')
    lines += [f'    {{"{c["name"]}",{routine(c)},{c["country_offset"]},{c["call_site_rva"]}}},' for c in w['candidates']]
    lines.append('};')
    globals_ = 'nullptr'
    if w['globals']:
        lines.append(f'inline constexpr WatchedGlobal {ident}_watched_globals[]={{')
        lines += [f'    {{"{g["name"]}",{g["rva"]},{g["size"]},{"true" if g["pointer"] else "false"}}},' for g in w['globals']]
        lines.append('};')
        globals_ = f'{ident}_watched_globals'
    owned = 'nullptr'
    names = [c['name'] for c in w['candidates']]
    if w.get('owned_lists'):
        lines.append(f'inline constexpr WatchOwnedList {ident}_watch_owned[]={{')
        for o in w['owned_lists']:
            r = o.get('registry') or {}
            registry = [r.get(k, '0') for k in ('global_rva', 'entries_offset', 'count_offset', 'entry_stride',
                                                 'entry_object_offset', 'object_id_offset', 'index_mask')]
            lines.append(f'    {{"{o["name"]}",{names.index(o["candidate"])},{routine(o["deleting_destructor"])},{o["list_offset"]},'
                         f'{o["count_offset"]},{o["vtable_rva"]},{o["object_size"]},{",".join(registry)}}},')
        lines.append('};')
        owned = f'{ident}_watch_owned'
    scratch = w.get('thread_scratch')
    scratch_ = ('{' + ','.join([routine(scratch['initializer'])] + [scratch[k] for k in (
        'tls_slot_offset', 'tls_guard_offset', 'pool_size', 'buffer_vtable_rva', 'buffer_size', 'element_size')]) + '}') if scratch else '{}'
    return ('{' + ','.join([routine(w['daily_update']), routine(w['deleting_destructor']), w['country_vtable_rva'],
                            w['country_size'], f'{ident}_watch_candidates', str(len(w['candidates'])),
                            globals_, str(len(w['globals'])), owned, str(len(w.get('owned_lists', []))), scratch_]) + '}')


def check_combat_skip_empty(build, combat):
    """The map insert and the micro update, reviewed; the count global both use; the SCombatParticipants layout the
    DLL reads (seven arrays 0x18 apart, the 16-bit field after the last count) and the result's flag at +8."""
    for name in ('insert', 'micro_update'):
        check_routine(f'{build}.combat_skip_empty.{name}', combat[name])
    insert, tick = combat['insert'], combat['micro_update']
    if insert['rva'] == tick['rva']:
        raise SystemExit(f'{build}.combat_skip_empty: the two routines must differ')
    count = hexnum(combat['count_rva'], f'{build}.combat_skip_empty.count_rva')
    if count % 4:
        raise SystemExit(f'{build}.combat_skip_empty.count_rva must be 4-byte aligned')
    rips = lambda r: {int(e['target'], 16) for e in r['externals'] if e['kind'] == 'rip'}
    # The map's fields as the insert reads them: slot array (count - 8), count, hash mask (+4), longest probe (+8).
    if not {count - 8, count, count + 4, count + 8} <= rips(insert):
        raise SystemExit(f'{build}.combat_skip_empty: the insert must read the slot array, count, hash mask and probe limit')
    if count not in rips(tick) or insert['rva'] not in {e['target'] for e in tick['externals'] if e['kind'] == 'call'}:
        raise SystemExit(f'{build}.combat_skip_empty: the micro update must empty the map (count) and call the insert')
    first = hexnum(combat['first_count_offset'], f'{build}.combat_skip_empty.first_count_offset')
    stride = hexnum(combat['array_stride'], f'{build}.combat_skip_empty.array_stride')
    tail = hexnum(combat['tail_offset'], f'{build}.combat_skip_empty.tail_offset')
    if combat['array_count'] != 7 or stride != 0x18 or first % 4 or tail != first + 6 * stride + 4:
        raise SystemExit(f'{build}.combat_skip_empty: unexpected SCombatParticipants layout')
    if hexnum(combat['inserted_offset'], f'{build}.combat_skip_empty.inserted_offset') != 8:
        raise SystemExit(f'{build}.combat_skip_empty: the insert result keeps `inserted` at +8')


def check_mega_afford_cache(build, cache):
    """CanAfford and FindBestPosition, reviewed and distinct; the evidence that the search reaches CanAfford and that its
    one call site passes seven arguments (the hook forwards seven)."""
    for name in ('can_afford', 'find_best'):
        check_routine(f'{build}.mega_afford_cache.{name}', cache[name])
    afford, best = cache['can_afford'], cache['find_best']
    if afford['rva'] == best['rva']:
        raise SystemExit(f'{build}.mega_afford_cache: the two routines must differ')
    evidence = cache['evidence']
    chain = evidence['call_chain']
    if len(chain) < 2 or chain[0] != best['rva'] or chain[-1] != afford['rva']:
        raise SystemExit(f'{build}.mega_afford_cache: the call chain must lead from FindBestPosition to CanAfford')
    for rva in chain:
        hexnum(rva, f'{build}.mega_afford_cache.call_chain')
    if len(set(chain)) != len(chain):
        raise SystemExit(f'{build}.mega_afford_cache: the call chain repeats a routine')
    if chain[1] not in {e['target'] for e in best['externals'] if e['kind'] in ('call', 'jump')}:
        raise SystemExit(f'{build}.mega_afford_cache: FindBestPosition must call the next routine of the chain directly')
    if evidence['find_best_arguments'] != 7:
        raise SystemExit(f'{build}.mega_afford_cache: the hook forwards exactly seven arguments')
    hexnum(evidence['find_best_call_site'], f'{build}.mega_afford_cache.find_best_call_site')


def check_tick_batch(build, batch):
    """CheckTick and HandleTurnTick, reviewed and distinct; every global CheckTick reads, among its externals; a
    turn-time table of 1 to 16 speeds ending at the fastest (0.0); the AI tick inside a day of at most 10 ticks; no
    reader of the define besides CheckTick and its load-time registration."""
    for name in ('check_tick', 'turn_tick'):
        check_routine(f'{build}.tick_batch.{name}', batch[name])
    tick, turn = batch['check_tick'], batch['turn_tick']
    if tick['rva'] == turn['rva']:
        raise SystemExit(f'{build}.tick_batch: the two routines must differ')
    rips = {int(e['target'], 16) for e in tick['externals'] if e['kind'] == 'rip'}
    for key in ('game_state_global_rva', 'turn_times_rva', 'commands_per_turn_rva', 'ticks_per_turn_rva'):
        if hexnum(batch[key], f'{build}.tick_batch.{key}') not in rips:
            raise SystemExit(f'{build}.tick_batch: CheckTick does not read {key}')
    # The batch computation reads the define and then, within a few instructions, g_nTicksPerTurn.
    offsets = lambda key: [int(e['offset'], 16) for e in tick['externals'] if e['kind'] == 'rip' and e['target'] == batch[key]]
    last_define = max(offsets('commands_per_turn_rva'))
    if not any(last_define < o <= last_define + 0x20 for o in offsets('ticks_per_turn_rva')):
        raise SystemExit(f'{build}.tick_batch: g_nTicksPerTurn must be read right after the define')
    if hexnum(batch['commands_per_turn_rva'], 'commands') % 4 or hexnum(batch['ticks_per_turn_rva'], 'per turn') % 4:
        raise SystemExit(f'{build}.tick_batch: the define and g_nTicksPerTurn are aligned ints')
    for key in ('state_tick_offset', 'idler_speed_offset', 'idler_multiplayer_offset'):
        hexnum(batch[key], f'{build}.tick_batch.{key}')
    if not isinstance(batch['speed_count'], int) or not 1 <= batch['speed_count'] <= 16:
        raise SystemExit(f'{build}.tick_batch.speed_count must be 1 to 16')
    if not (isinstance(batch['ai_tick'], int) and isinstance(batch['day_ticks'], int) and
            0 < batch['ai_tick'] < batch['day_ticks'] <= 10):
        raise SystemExit(f'{build}.tick_batch: the AI tick must lie inside a day of at most 10 ticks')
    times = batch['evidence']['turn_times']
    if len(times) != batch['speed_count'] or times[-1] != 0:
        raise SystemExit(f'{build}.tick_batch: the turn-time table must end at the fastest speed (0.0)')
    readers = [r for r in batch['evidence']['define_readers'] if r != tick['rva']]
    if readers not in ([], ['registration thunk']):
        raise SystemExit(f'{build}.tick_batch: the define has readers besides CheckTick and its registration: {readers}')


def check_mimalloc_heap(build, heap):
    """The five C runtime heap routines, reviewed and distinct; each loads the heap handle global; _realloc_base calls
    _malloc_base and _free_base directly; and they are the only routines that load the handle."""
    for name in HEAP_ROUTINES:
        check_routine(f'{build}.mimalloc_heap.{name}', heap[name])
    if len({heap[n]['rva'] for n in HEAP_ROUTINES}) != len(HEAP_ROUTINES):
        raise SystemExit(f'{build}.mimalloc_heap: the five routines must be distinct')
    handle = heap['crt_heap']
    hexnum(handle, f'{build}.mimalloc_heap.crt_heap')
    for name in HEAP_ROUTINES:
        if ('rip', handle) not in {(e['kind'], e['target']) for e in heap[name]['externals']}:
            raise SystemExit(f'{build}.mimalloc_heap.{name} does not load the heap handle')
    calls = {e['target'] for e in heap['realloc_base']['externals'] if e['kind'] == 'call'}
    if not {heap['malloc_base']['rva'], heap['free_base']['rva']} <= calls:
        raise SystemExit(f'{build}.mimalloc_heap: _realloc_base must call _malloc_base and _free_base')
    if sorted(heap['evidence']['only_loads_of_crt_heap']) != sorted(heap[n]['rva'] for n in HEAP_ROUTINES):
        raise SystemExit(f'{build}.mimalloc_heap: other code loads the heap handle')
    # The engine's shared scripted trigger instances, served under one lock: the builder calls the cache's
    # lookup and release, the release reads the cache's globals, and the builder publishes before it fills.
    for name in INSTANCE_ROUTINES:
        check_routine(f'{build}.mimalloc_heap.{name}', heap[name])
    cache = heap['evidence']['instance_cache']
    build_calls = {e['target'] for e in heap['instance_build']['externals'] if e['kind'] == 'call'}
    if not {cache['lookup'], heap['instance_release']['rva']} <= build_calls:
        raise SystemExit(f'{build}.mimalloc_heap: the instance builder must call the cache lookup and release')
    release_reads = {e['target'] for e in heap['instance_release']['externals'] if e['kind'] == 'rip'}
    if not cache['globals'] or not set(cache['globals']) <= release_reads:
        raise SystemExit(f'{build}.mimalloc_heap: the instance release must read the cache globals')
    if not hexnum(cache['publish'], 'publish') < hexnum(cache['fill'], 'fill') or cache['lock_imports_called'] != 'none':
        raise SystemExit(f'{build}.mimalloc_heap: the instance cache is not the reviewed unlocked publish-then-fill shape')
    # The engine's deferred modifier links: the value's destructor, the run before the link pass's loop (it loads
    # the registry), and the registry's layout; tools/heap_swap.py proves the shape.
    check_routine(f'{build}.mimalloc_heap.value_release', heap['value_release'])
    link = heap['link_pass']
    check_routine(f'{build}.mimalloc_heap.link_pass.routine', link['routine'])
    start = hexnum(link['routine']['rva'], 'link pass')
    site, original = hexnum(link['site'], f'{build}.mimalloc_heap.link_pass.site'), bytes.fromhex(link['original'])
    if link['length'] != len(original) or not 5 <= len(original) <= 16 or not start <= site <= start + link['routine']['size'] - len(original):
        raise SystemExit(f'{build}.mimalloc_heap.link_pass: 5 to 16 reviewed bytes inside the pass')
    registry = hexnum(heap['link_registry'], f'{build}.mimalloc_heap.link_registry')
    if ('rip', heap['link_registry']) not in {(e['kind'], e['target']) for e in link['routine']['externals']}:
        raise SystemExit(f'{build}.mimalloc_heap: the link pass does not read the registry')
    if site + len(original) + struct.unpack_from('<i', original, len(original) - 4)[0] != registry:
        raise SystemExit(f'{build}.mimalloc_heap.link_pass: the run does not load the registry')
    if not isinstance(heap['link_register'], int) or heap['link_register'] in (4,) or not 0 <= heap['link_register'] < 16:
        raise SystemExit(f'{build}.mimalloc_heap.link_register: a general register other than rsp')
    for name in ('link_data_offset', 'link_count_offset', 'link_target_offset'):
        hexnum(heap[name], f'{build}.mimalloc_heap.{name}')
    links = heap['evidence']['modifier_links']
    if links['clear'] not in {e['target'] for e in link['routine']['externals'] if e['kind'] == 'call'}:
        raise SystemExit(f'{build}.mimalloc_heap: the link pass does not call the registry\'s clear')
    if not hexnum(link['site'], 'site') < hexnum(links['link_store'], 'link store') < start + link['routine']['size']:
        raise SystemExit(f'{build}.mimalloc_heap: the link store does not follow the run inside the pass')


def mimalloc_heap_literal(manifest, mask):
    if not mask & FEATURES['mimalloc_heap']:
        return '{}'
    c = manifest['mimalloc_heap']
    routine = lambda r: f'{{{r["rva"]},{r["size"]},"{r["sha256"]}"}}'
    link = c['link_pass']
    original = bytes.fromhex(link['original'])
    run = ('{' + routine(link['routine']) + f',{link["site"]},{len(original)},{{' +
           ','.join(f'0x{b:02x}' for b in original) + '}}')
    return ('{' + ','.join(routine(c[n]) for n in HEAP_ROUTINES) + f',{c["crt_heap"]},' +
            ','.join(routine(c[n]) for n in INSTANCE_ROUTINES) + f',{routine(c["value_release"])},{run},' +
            ','.join([c['link_registry'], str(c['link_register']), c['link_data_offset'], c['link_count_offset'],
                      c['link_target_offset']]) + '}')


def tick_batch_literal(manifest, mask):
    if not mask & FEATURES['tick_batch']:
        return '{}'
    c = manifest['tick_batch']
    routine = lambda r: f'{{{r["rva"]},{r["size"]},"{r["sha256"]}"}}'
    return (f'{{{routine(c["check_tick"])},{routine(c["turn_tick"])},{c["game_state_global_rva"]},{c["state_tick_offset"]},'
            f'{c["idler_speed_offset"]},{c["idler_multiplayer_offset"]},{c["turn_times_rva"]},{c["speed_count"]},'
            f'{c["commands_per_turn_rva"]},{c["ticks_per_turn_rva"]},{c["ai_tick"]},{c["day_ticks"]}}}')


def mega_afford_cache_literal(manifest, mask):
    if not mask & FEATURES['mega_afford_cache']:
        return '{}'
    c = manifest['mega_afford_cache']
    routine = lambda r: f'{{{r["rva"]},{r["size"]},"{r["sha256"]}"}}'
    return f'{{{routine(c["can_afford"])},{routine(c["find_best"])}}}'


def combat_skip_empty_literal(manifest, mask):
    if not mask & FEATURES['combat_skip_empty']:
        return '{}'
    c = manifest['combat_skip_empty']
    routine = lambda r: f'{{{r["rva"]},{r["size"]},"{r["sha256"]}"}}'
    return (f'{{{routine(c["insert"])},{routine(c["micro_update"])},{c["count_rva"]},{c["first_count_offset"]},'
            f'{c["array_stride"]},{c["array_count"]},{c["tail_offset"]},{c["inserted_offset"]}}}')


def research_cadence_literal(manifest, mask):
    if not mask & FEATURES['research_cadence']:
        return '{}'
    r = manifest['research_cadence']
    routine = lambda x: f'{{{x["rva"]},{x["size"]},"{x["sha256"]}"}}'
    return ('{' + ','.join([routine(r['modifier']), routine(r['gain']), routine(r['daily_update']),
                            r['owner_offset'], r['status_offset'], str(r['categories']),
                            str(r['month_days']), str(r['research_day'])]) + '}')


def check_fleet_trace(build, fleet):
    targets = fleet['targets']
    if not 0 < len(targets) <= FLEET_TRACE_CAPACITY:
        raise SystemExit(f'{build}: fleet_trace lists 1 to {FLEET_TRACE_CAPACITY} kernels')
    if [t['id'] for t in targets] != list(range(FLEET_TRACE_FIRST_ID, FLEET_TRACE_FIRST_ID + len(targets))):
        raise SystemExit(f'{build}: fleet_trace ids must run from {FLEET_TRACE_FIRST_ID} in order')
    rvas = set()
    for target in targets:
        check_routine(f'{build}.fleet_trace.{target["name"]}', target)
        if target['abi'] not in FLEET_TRACE_ABIS or target['arguments'] != 1:
            raise SystemExit(f'{build}: fleet_trace {target["name"]} needs one argument and an abi in {FLEET_TRACE_ABIS}')
        if any(e['kind'] == 'jump' for e in target['externals']):
            raise SystemExit(f'{build}: fleet_trace {target["name"]} must have its own body, not forward')
        if target['rva'] in rvas:
            raise SystemExit(f'{build}: fleet_trace {target["name"]} duplicates a kernel')
        rvas.add(target['rva'])


def check_code_patches(build, patches, mask):
    """Each patch: one patch feature, a site inside its reviewed routine, equal-length distinct byte images.
    Every qualified patch feature has at least one patch, and no patch names an unqualified feature."""
    if not patches:
        raise SystemExit(f'{build}: code_patches is empty')
    names, sites = set(), []
    for patch in patches:
        what = f'{build}.code_patches.{patch["name"]}'
        if patch['feature'] not in CODE_PATCH_FEATURES:
            raise SystemExit(f'{what}: feature must be one of {CODE_PATCH_FEATURES}')
        if not mask & FEATURES[patch['feature']]:
            raise SystemExit(f'{what}: its feature is not qualified for this build')
        check_routine(what, patch['routine'])
        start, size = int(patch['routine']['rva'], 16), patch['routine']['size']
        site = hexnum(patch['site'], f'{what}.site')
        for key in ('original', 'patched'):
            if not re.fullmatch(r'(?:[0-9a-f]{2})+', patch[key]):
                raise SystemExit(f'{what}.{key} must be lowercase hex bytes')
        length = len(patch['original']) // 2
        if len(patch['patched']) // 2 != length or not 0 < length <= CODE_PATCH_MAX_BYTES:
            raise SystemExit(f'{what}: original and patched must be 1 to {CODE_PATCH_MAX_BYTES} bytes, the same length')
        if patch['original'] == patch['patched']:
            raise SystemExit(f'{what}: patched equals original')
        if not start <= site <= start + size - length:
            raise SystemExit(f'{what}: site outside its routine')
        if patch['name'] in names or any(s < site + length and site < s + n for s, n in sites):
            raise SystemExit(f'{what}: duplicate name or overlapping site')
        names.add(patch['name'])
        sites.append((site, length))
    for feature in CODE_PATCH_FEATURES:
        if mask & FEATURES[feature] and not any(p['feature'] == feature for p in patches):
            raise SystemExit(f'{build}.{feature}: qualified without a code patch')


def code_patch_literal(ident, manifest, mask, lines):
    """Appends the patch table to `lines`; returns the adapter fields (pointer, count)."""
    if not any(mask & FEATURES[f] for f in CODE_PATCH_FEATURES):
        return 'nullptr,0'
    patches = manifest['code_patches']
    as_bytes = lambda h: '{' + ','.join(f'0x{h[i:i + 2]}' for i in range(0, len(h), 2)) + '}'
    lines.append(f'inline constexpr CodePatch {ident}_code_patches[]={{')
    for p in patches:
        r = p['routine']
        lines.append(f'    {{{FEATURES[p["feature"]]}ull,"{p["name"]}",{{{r["rva"]},{r["size"]},"{r["sha256"]}"}},{p["site"]},'
                     f'{len(p["original"]) // 2},{as_bytes(p["original"])},{as_bytes(p["patched"])}}},')
    lines.append('};')
    return f'{ident}_code_patches,{len(patches)}'


def check_render_cap(build, cap):
    """RenderFrame and the micro update, reviewed; a sane frame cap and running window."""
    for name in ('render_frame', 'micro_update'):
        check_routine(f'{build}.render_cap.{name}', cap[name])
    if cap['render_frame']['rva'] == cap['micro_update']['rva']:
        raise SystemExit(f'{build}.render_cap: the two routines must differ')
    if not isinstance(cap['call_sites'], int) or cap['call_sites'] < 5:
        raise SystemExit(f'{build}.render_cap: RenderFrame needs at least 5 agreeing call sites')
    if not isinstance(cap['max_fps'], int) or not 1 <= cap['max_fps'] <= 240:
        raise SystemExit(f'{build}.render_cap.max_fps must be 1 to 240')
    if not isinstance(cap['running_window_ms'], int) or not 50 <= cap['running_window_ms'] <= 5000:
        raise SystemExit(f'{build}.render_cap.running_window_ms must be 50 to 5000')


def render_cap_literal(manifest, mask):
    if not mask & FEATURES['render_cap']:
        return '{}'
    c = manifest['render_cap']
    routine = lambda r: f'{{{r["rva"]},{r["size"]},"{r["sha256"]}"}}'
    return (f'{{{routine(c["render_frame"])},{routine(c["micro_update"])},{c["call_sites"]},{c["max_fps"]},'
            f'{c["running_window_ms"]}}}')


# Fleet power cache: CalcMilitaryPower, the fleet's ship array (a CPdxArray: data pointer, count 12 bytes
# after it), and the reviewed GUI call sites. tools/fleet_power_cache.py --fixture checks each site is a call to it.
FLEET_POWER_MAX_SITES = 64  # src/fleet_power_cache.cpp


def check_fleet_power_cache(build, cache, mask):
    if not mask & FEATURES['weekly_ai']:
        raise SystemExit(f'{build}.fleet_power_cache: needs weekly AI qualified (its game date fields)')
    check_routine(f'{build}.fleet_power_cache.power', cache['power'])
    ships = hexnum(cache['ships_offset'], f'{build}.fleet_power_cache.ships_offset')
    if ships % 8 or hexnum(cache['ship_count_offset'], f'{build}.fleet_power_cache.ship_count_offset') != ships + 12:
        raise SystemExit(f'{build}.fleet_power_cache: the ship array is an aligned pointer with its count 12 bytes after it')
    if not isinstance(cache['max_age_ms'], int) or not 50 <= cache['max_age_ms'] <= 5000:
        raise SystemExit(f'{build}.fleet_power_cache.max_age_ms must be 50 to 5000')
    sites = cache['sites']
    if not 1 <= len(sites) <= FLEET_POWER_MAX_SITES:
        raise SystemExit(f'{build}.fleet_power_cache: 1 to {FLEET_POWER_MAX_SITES} GUI call sites')
    seen = set()
    for site in sites:
        at = hexnum(site['site'], f'{build}.fleet_power_cache site')
        span = site['routine']
        begin = hexnum(span['rva'], f'{build}.fleet_power_cache {site["site"]} routine.rva')
        if not isinstance(span['size'], int) or not begin <= at <= begin + span['size'] - 5:
            raise SystemExit(f'{build}.fleet_power_cache: site {site["site"]} lies outside its routine')
        if not re.fullmatch(r'[0-9a-f]{64}', span['sha256']):
            raise SystemExit(f'{build}.fleet_power_cache: site {site["site"]} routine sha256')
        if not site.get('evidence'):
            raise SystemExit(f'{build}.fleet_power_cache: site {site["site"]} needs the evidence that it is GUI code')
        if at in seen:
            raise SystemExit(f'{build}.fleet_power_cache: duplicate site {site["site"]}')
        seen.add(at)


def check_gui_sites(build, feature, sites, limit):
    """Reviewed GUI call sites: each inside its routine span, with a hash and the evidence that it is GUI code."""
    if not 1 <= len(sites) <= limit:
        raise SystemExit(f'{build}.{feature}: 1 to {limit} GUI call sites')
    seen = set()
    for site in sites:
        at = hexnum(site['site'], f'{build}.{feature} site')
        span = site['routine']
        begin = hexnum(span['rva'], f'{build}.{feature} {site["site"]} routine.rva')
        if not isinstance(span['size'], int) or not begin <= at <= begin + span['size'] - 5:
            raise SystemExit(f'{build}.{feature}: site {site["site"]} lies outside its routine')
        if not re.fullmatch(r'[0-9a-f]{64}', span['sha256']):
            raise SystemExit(f'{build}.{feature}: site {site["site"]} routine sha256')
        if not site.get('evidence'):
            raise SystemExit(f'{build}.{feature}: site {site["site"]} needs the evidence that it is GUI code')
        if at in seen:
            raise SystemExit(f'{build}.{feature}: duplicate site {site["site"]}')
        seen.add(at)


def gui_sites_literal(ident, name, sites, lines):
    lines.append(f'inline constexpr GuiCallSite {ident}_{name}[]={{')
    lines += [f'    {{{s["site"]},{{{s["routine"]["rva"]},{s["routine"]["size"]},"{s["routine"]["sha256"]}"}}}},' for s in sites]
    lines.append('};')
    return f'{ident}_{name},{len(sites)}'


def check_fleet_upgrade_cache(build, cache, mask):
    if not mask & FEATURES['weekly_ai']:
        raise SystemExit(f'{build}.fleet_upgrade_cache: needs weekly AI qualified (its game date fields)')
    for name in ('afford', 'append'):
        check_routine(f'{build}.fleet_upgrade_cache.{name}', cache[name])
    if cache['afford']['rva'] == cache['append']['rva']:
        raise SystemExit(f'{build}.fleet_upgrade_cache: the two routines must differ')
    if cache['append']['rva'] not in [e['target'] for e in cache['afford']['externals'] if e['kind'] == 'call']:
        raise SystemExit(f'{build}.fleet_upgrade_cache: CanAffordUpgrade must call the append it is answered with')
    ships = hexnum(cache['ships_offset'], f'{build}.fleet_upgrade_cache.ships_offset')
    if ships % 8 or hexnum(cache['ship_count_offset'], f'{build}.fleet_upgrade_cache.ship_count_offset') != ships + 12:
        raise SystemExit(f'{build}.fleet_upgrade_cache: the ship array is an aligned pointer with its count 12 bytes after it')
    if hexnum(cache['reason_text_offset'], f'{build}.fleet_upgrade_cache.reason_text_offset') % 8:
        raise SystemExit(f'{build}.fleet_upgrade_cache.reason_text_offset must be 8-byte aligned')
    if not isinstance(cache['max_age_ms'], int) or not 50 <= cache['max_age_ms'] <= 5000:
        raise SystemExit(f'{build}.fleet_upgrade_cache.max_age_ms must be 50 to 5000')
    if not isinstance(cache['settle_ms'], int) or not 0 < cache['settle_ms'] < cache['max_age_ms']:
        raise SystemExit(f'{build}.fleet_upgrade_cache.settle_ms must be positive and below max_age_ms')
    check_gui_sites(build, 'fleet_upgrade_cache', cache['sites'], FLEET_POWER_MAX_SITES)


def fleet_upgrade_cache_literal(ident, manifest, mask, lines):
    if not mask & FEATURES['fleet_upgrade_cache']:
        return '{}'
    c = manifest['fleet_upgrade_cache']
    sites = gui_sites_literal(ident, 'fleet_upgrade_sites', c['sites'], lines)
    routine = lambda r: f'{{{r["rva"]},{r["size"]},"{r["sha256"]}"}}'
    return (f'{{{routine(c["afford"])},{routine(c["append"])},{c["ships_offset"]},{c["ship_count_offset"]},'
            f'{c["reason_text_offset"]},{c["max_age_ms"]},{c["settle_ms"]},{sites}}}')


def check_fleet_reinforce_throttle(build, throttle):
    check_routine(f'{build}.fleet_reinforce_throttle.grid_update', throttle['grid_update'])
    controller = hexnum(throttle['controller_offset'], f'{build}.fleet_reinforce_throttle.controller_offset')
    flag = hexnum(throttle['flag_offset'], f'{build}.fleet_reinforce_throttle.flag_offset')
    if controller % 8 or flag == controller:
        raise SystemExit(f'{build}.fleet_reinforce_throttle: an aligned controller and a separate flag byte')
    if not isinstance(throttle['interval_ms'], int) or not 100 <= throttle['interval_ms'] <= 5000:
        raise SystemExit(f'{build}.fleet_reinforce_throttle.interval_ms must be 100 to 5000')
    check_gui_sites(build, 'fleet_reinforce_throttle', throttle['sites'], FLEET_POWER_MAX_SITES)


# The most strings and state bytes a tooltip may have (src/tooltip_cache.cpp: max_strings, max_state).
TOOLTIP_MAX_STRINGS = 8
TOOLTIP_MAX_STATE = 64


def check_span(name, span):
    hexnum(span['rva'], f'{name}.rva')
    if not isinstance(span['size'], int) or span['size'] <= 0 or not re.fullmatch(r'[0-9a-f]{64}', span['sha256']):
        raise SystemExit(f'{name}: a span needs a positive size and a sha256')


def check_tooltip_cache(build, tip, mask):
    if not mask & FEATURES['weekly_ai']:
        raise SystemExit(f'{build}.tooltip_cache: needs weekly AI qualified (its game date fields)')
    check_span(f'{build}.tooltip_cache.update', tip['update'])
    for name in ('assign', 'reset'):
        check_routine(f'{build}.tooltip_cache.{name}', tip[name])
    if tip['reset']['externals']:
        raise SystemExit(f'{build}.tooltip_cache.reset: the tooltip reset is a leaf')
    update = hexnum(tip['update']['rva'], 'update'), tip['update']['size']
    sites = {}
    for name in ('handler_site', 'idler_site', 'mouse_site'):
        at = hexnum(tip[name], f'{build}.tooltip_cache.{name}')
        if not update[0] <= at <= update[0] + update[1] - 6:
            raise SystemExit(f'{build}.tooltip_cache.{name}: outside Update')
        sites[name] = at
    if len(set(sites.values())) != 3 or not sites['handler_site'] < sites['idler_site']:
        raise SystemExit(f'{build}.tooltip_cache: three distinct sites, the handler asked before the idler')
    for name in ('handler_slot_offset', 'build_slot_offset', 'mouse_slot_offset', 'input_offset'):
        if hexnum(tip[name], f'{build}.tooltip_cache.{name}') % 8:
            raise SystemExit(f'{build}.tooltip_cache.{name}: a virtual slot or pointer field is 8-byte aligned')
    hexnum(tip['idler_global'], f'{build}.tooltip_cache.idler_global')
    strings, size = tip['strings'], hexnum(tip['string_size'], 'string_size')
    text, state = hexnum(tip['text_offset'], 'text_offset'), hexnum(tip['state_offset'], 'state_offset')
    state_size = hexnum(tip['state_size'], 'state_size')
    if not isinstance(strings, int) or not 1 <= strings <= TOOLTIP_MAX_STRINGS or state != strings * size or             not 0 < state_size <= TOOLTIP_MAX_STATE or text % 8 or text + 0x20 > size:
        raise SystemExit(f'{build}.tooltip_cache: the tooltip is 1 to {TOOLTIP_MAX_STRINGS} strings, then its state '
                         f'(at most {TOOLTIP_MAX_STATE} bytes)')
    if not isinstance(tip['max_age_ms'], int) or not 50 <= tip['max_age_ms'] <= 1000:
        raise SystemExit(f'{build}.tooltip_cache.max_age_ms must be 50 to 1000')
    if not isinstance(tip['settle_ms'], int) or not 0 < tip['settle_ms'] < tip['max_age_ms']:
        raise SystemExit(f'{build}.tooltip_cache.settle_ms must be positive and below max_age_ms')
    if not tip.get('evidence'):
        raise SystemExit(f'{build}.tooltip_cache needs its evidence')


def tooltip_cache_literal(manifest, mask):
    if not mask & FEATURES['tooltip_cache']:
        return '{}'
    t = manifest['tooltip_cache']
    routine = lambda r: f'{{{r["rva"]},{r["size"]},"{r["sha256"]}"}}'
    return (f'{{{routine(t["update"])},{routine(t["assign"])},{routine(t["reset"])},'
            f'{t["handler_site"]},{t["idler_site"]},{t["mouse_site"]},'
            f'{t["handler_slot_offset"]},{t["build_slot_offset"]},{t["mouse_slot_offset"]},'
            f'{t["idler_global"]},{t["input_offset"]},'
            f'{t["strings"]},{t["string_size"]},{t["text_offset"]},{t["state_offset"]},{t["state_size"]},'
            f'{t["max_age_ms"]},{t["settle_ms"]}}}')


# Ship daily update (src/ship_daily.hpp): its routines, the update's return address after the regen call, and
# the fields, in ShipDailyLayout's order. tools/ship_daily.py reads every one from the instructions.
SHIP_DAILY_ROUTINES = ('update', 'experience', 'regen', 'owner')
SHIP_DAILY_GLOBALS = ('fleet_registry_global', 'null_fleet_global')
SHIP_DAILY_FIELDS = ('ship_fleet_id', 'fleet_id', 'fleet_combat', 'combat_count', 'fleet_combat_flag')
SHIP_DAILY_SHIP = ('hull', 'hull_max', 'hull_rate', 'armor', 'armor_max', 'armor_ratio', 'armor_rate',
                   'shield', 'shield_max', 'shield_ratio', 'shield_rate')


def check_ship_daily(build, daily, mask):
    name = f'{build}.ship_daily'
    if not mask & FEATURES['weekly_ai']:
        raise SystemExit(f'{name}: needs weekly AI qualified (its registry shape, country lookup and cadence)')
    for r in SHIP_DAILY_ROUTINES:
        check_routine(f'{name}.{r}', daily[r])
    update = daily['update']
    ret = hexnum(daily['regen_return'], f'{name}.regen_return')
    if not hexnum(update['rva'], 'update') + 5 <= ret <= hexnum(update['rva'], 'update') + update['size']:
        raise SystemExit(f'{name}.regen_return must lie inside the update')
    for key in SHIP_DAILY_GLOBALS + ('exp_gain_global',):
        if hexnum(daily[key], f'{name}.{key}') % 8:
            raise SystemExit(f'{name}.{key}: a pointer or fixed-point global is 8-byte aligned')
    for key in SHIP_DAILY_FIELDS + ('fleet_owner_id',):
        if hexnum(daily[key], f'{name}.{key}') % 4:
            raise SystemExit(f'{name}.{key}: a 32-bit field is 4-byte aligned')
    ship = [hexnum(daily[k], f'{name}.{k}') for k in SHIP_DAILY_SHIP]
    if len(set(ship)) != len(ship) or any(v % 8 for v in ship):
        raise SystemExit(f'{name}: the ship fields are distinct and 8-byte aligned')
    if not daily.get('evidence'):
        raise SystemExit(f'{name} needs its evidence')


def ship_daily_literal(manifest, mask):
    if not mask & (FEATURES['ship_exp_idle'] | FEATURES['ai_ship_regen_weekly']):
        return '{}'
    d = manifest['ship_daily']
    routines = ','.join(f'{{{d[r]["rva"]},{d[r]["size"]},"{d[r]["sha256"]}"}}' for r in SHIP_DAILY_ROUTINES)
    return (f'{{{routines},{d["regen_return"]},{d["fleet_registry_global"]},{d["null_fleet_global"]},'
            f'{",".join(d[k] for k in SHIP_DAILY_FIELDS)},{d["exp_gain_global"]},{d["fleet_owner_id"]},'
            f'{",".join(d[k] for k in SHIP_DAILY_SHIP)}}}')


def check_cursor_path_cache(build, cache, mask):
    if not mask & FEATURES['weekly_ai']:
        raise SystemExit(f'{build}.cursor_path_cache: needs weekly AI qualified (its game date fields)')
    check_routine(f'{build}.cursor_path_cache.can_move', cache['can_move'])
    if not isinstance(cache['max_age_ms'], int) or not 50 <= cache['max_age_ms'] <= 2000:
        raise SystemExit(f'{build}.cursor_path_cache.max_age_ms must be 50 to 2000')
    check_gui_sites(build, 'cursor_path_cache', cache['sites'], FLEET_POWER_MAX_SITES)


def cursor_path_cache_literal(ident, manifest, mask, lines):
    if not mask & FEATURES['cursor_path_cache']:
        return '{}'
    c = manifest['cursor_path_cache']
    sites = gui_sites_literal(ident, 'cursor_path_sites', c['sites'], lines)
    r = c['can_move']
    return f'{{{{{r["rva"]},{r["size"]},"{r["sha256"]}"}},{c["max_age_ms"]},{sites}}}'


def fleet_reinforce_throttle_literal(ident, manifest, mask, lines):
    if not mask & FEATURES['fleet_reinforce_throttle']:
        return '{}'
    t = manifest['fleet_reinforce_throttle']
    sites = gui_sites_literal(ident, 'reinforce_sites', t['sites'], lines)
    g = t['grid_update']
    return (f'{{{{{g["rva"]},{g["size"]},"{g["sha256"]}"}},{t["controller_offset"]},{t["flag_offset"]},{t["interval_ms"]},'
            f'{sites}}}')


def fleet_power_cache_literal(ident, manifest, mask, lines):
    if not mask & FEATURES['fleet_power_cache']:
        return '{}'
    c = manifest['fleet_power_cache']
    lines.append(f'inline constexpr GuiCallSite {ident}_fleet_power_sites[]={{')
    lines += [f'    {{{s["site"]},{{{s["routine"]["rva"]},{s["routine"]["size"]},"{s["routine"]["sha256"]}"}}}},'
              for s in c['sites']]
    lines.append('};')
    p = c['power']
    return (f'{{{{{p["rva"]},{p["size"]},"{p["sha256"]}"}},{c["ships_offset"]},{c["ship_count_offset"]},{c["max_age_ms"]},'
            f'{ident}_fleet_power_sites,{len(c["sites"])}}}')


# Fast save writer: the routines the DLL hooks, calls or relies on and the fields it reads, in the order of
# SaveWriterLayout; tools/save_writer.py checks them against the instructions.
SAVE_WRITER_ROUTINES = ('write_data', 'get_size', 'write_text', 'blob_append', 'blob_grow', 'write_token',
                        'write_indent', 'write_key', 'write_string', 'write_token_value', 'write_many', 'write_raw',
                        'lexer_table', 'lexer_rebuild')
SAVE_WRITER_OFFSETS = ('file_blob', 'file_position', 'blob_data', 'blob_capacity', 'blob_size', 'writer_depth',
                       'writer_file', 'writer_binary', 'lexer_entries', 'lexer_built', 'lexer_wanted',
                       'lexer_entry_size', 'string_text', 'slot_write_text', 'slot_write_data', 'slot_get_size')
SAVE_WRITER_TOKENS = ('token_end_of_line', 'token_indent', 'token_fixed_point')
SAVE_WRITER_POINTERS = ('file_blob', 'blob_data', 'writer_file', 'lexer_entries', 'string_text', 'slot_write_text',
                        'slot_write_data', 'slot_get_size')


def check_save_writer(build, writer):
    for name in SAVE_WRITER_ROUTINES:
        check_routine(f'{build}.save_writer.{name}', writer[name])
    if len({writer[name]['rva'] for name in SAVE_WRITER_ROUTINES}) != len(SAVE_WRITER_ROUTINES):
        raise SystemExit(f'{build}.save_writer: the routines must differ')
    value = {key: hexnum(writer[key], f'{build}.save_writer.{key}') for key in SAVE_WRITER_OFFSETS + SAVE_WRITER_TOKENS}
    if any(value[key] % 8 for key in SAVE_WRITER_POINTERS):
        raise SystemExit(f'{build}.save_writer: pointer fields and virtual slots must be 8-byte aligned')
    if any(value[key] % 4 for key in ('file_position', 'blob_capacity', 'blob_size', 'writer_depth', 'lexer_built', 'lexer_wanted')):
        raise SystemExit(f'{build}.save_writer: 32-bit fields must be 4-byte aligned')
    if len({value[key] for key in ('slot_write_text', 'slot_write_data', 'slot_get_size')}) != 3 or not value['lexer_entry_size']:
        raise SystemExit(f'{build}.save_writer: three distinct virtual slots and a token entry size')
    if value['token_fixed_point'] in (value['token_end_of_line'], value['token_indent']):
        raise SystemExit(f'{build}.save_writer: the end-of-line and indent tokens must not be the fixed-point token')
    for key in ('quote_rva', 'escaped_backslash_rva', 'escaped_quote_rva'):
        hexnum(writer['evidence'][key], f'{build}.save_writer.evidence.{key}')


def save_writer_literal(manifest, mask):
    if not mask & FEATURES['save_fast_writer']:
        return '{}'
    w = manifest['save_writer']
    routine = lambda r: f'{{{r["rva"]},{r["size"]},"{r["sha256"]}"}}'
    return ('{' + ','.join([routine(w[name]) for name in SAVE_WRITER_ROUTINES] +
                           [w[key] for key in SAVE_WRITER_OFFSETS + SAVE_WRITER_TOKENS]) + '}')




# Fast save formats: the two printf thunks, the routines they end in and their option bits;
# tools/save_format.py checks them against the instructions.
SAVE_FORMAT_ROUTINES = ('sprintf_thunk', 'snprintf_thunk', 'vsnprintf', 'options_getter', 'runtime')


def check_save_format(build, formats):
    for name in SAVE_FORMAT_ROUTINES:
        check_routine(f'{build}.save_format.{name}', formats[name])
    if len({formats[name]['rva'] for name in SAVE_FORMAT_ROUTINES}) != len(SAVE_FORMAT_ROUTINES):
        raise SystemExit(f'{build}.save_format: the routines must differ')
    options = [formats['sprintf_option'], formats['snprintf_option']]
    if any(not isinstance(o, int) or o <= 0 or o & (o - 1) or o >= 0x80 for o in options) or options[0] == options[1]:
        raise SystemExit(f'{build}.save_format: the two options must be distinct single bits')
    calls = lambda name: {e['target'] for e in formats[name]['externals'] if e['kind'] == 'call'}
    ends = {formats['options_getter']['rva'], formats['runtime']['rva']}
    if calls('sprintf_thunk') != ends or calls('vsnprintf') != ends or calls('snprintf_thunk') != {formats['vsnprintf']['rva']}:
        raise SystemExit(f'{build}.save_format: each thunk must end in the options getter and the runtime, and nothing else')


def save_format_literal(manifest, mask):
    if not mask & FEATURES['save_fast_format']:
        return '{}'
    f = manifest['save_format']
    routine = lambda r: f'{{{r["rva"]},{r["size"]},"{r["sha256"]}"}}'
    return ('{' + ','.join([routine(f[name]) for name in SAVE_FORMAT_ROUTINES] +
                           [str(f['sprintf_option']), str(f['snprintf_option'])]) + '}')


# Modifier cascade gate: the five routines, the node and modifier fields and the held call sites;
# tools/modifier_cascade_gate.py checks them against the instructions. src/modifier_cascade_gate.hpp holds the limit.
CASCADE_GATE_ROUTINES = ('cascade', 'rebuild', 'enqueue', 'merge', 'append_parent')
CASCADE_GATE_FIELDS = ('node_lock', 'node_modifier', 'entries', 'entry_count', 'entry_size', 'entry_type', 'parents',
                       'parent_count', 'parent_size', 'parent_multiplier', 'parent_name', 'parent_category', 'name_hash_slot')
CASCADE_GATE_MAX_SITES = 8
CASCADE_GATE_CALL_LENGTH = 5


def check_cascade_gate(build, gate):
    for name in CASCADE_GATE_ROUTINES:
        check_routine(f'{build}.modifier_cascade_gate.{name}', gate[name])
    if len({gate[name]['rva'] for name in CASCADE_GATE_ROUTINES}) != len(CASCADE_GATE_ROUTINES):
        raise SystemExit(f'{build}.modifier_cascade_gate: the routines must differ')
    field = {name: hexnum(gate[name], f'{build}.modifier_cascade_gate.{name}') for name in CASCADE_GATE_FIELDS}
    for name in ('node_lock', 'node_modifier', 'entries', 'parents', 'parent_name', 'name_hash_slot'):
        if field[name] % 8:
            raise SystemExit(f'{build}.modifier_cascade_gate.{name}: a pointer, lock or object is 8-byte aligned')
    for size, inside in (('entry_size', ('entry_type',)), ('parent_size', ('parent_multiplier', 'parent_name', 'parent_category'))):
        if field[size] <= 0 or field[size] & (field[size] - 1) or any(field[name] >= field[size] for name in inside):
            raise SystemExit(f'{build}.modifier_cascade_gate.{size}: a power of two that holds its fields')
    if len({field[name] for name in ('parent_multiplier', 'parent_name', 'parent_category')}) != 3:
        raise SystemExit(f'{build}.modifier_cascade_gate: the three parent fields must differ')
    if gate['call_length'] != CASCADE_GATE_CALL_LENGTH:
        raise SystemExit(f'{build}.modifier_cascade_gate: a held site is a {CASCADE_GATE_CALL_LENGTH}-byte call')
    sites = gate['sites']
    if not 1 <= len(sites) <= CASCADE_GATE_MAX_SITES:
        raise SystemExit(f'{build}.modifier_cascade_gate: 1 to {CASCADE_GATE_MAX_SITES} held call sites')
    seen = set()
    for site in sites:
        at = hexnum(site['site'], f'{build}.modifier_cascade_gate site')
        check_routine(f'{build}.modifier_cascade_gate site {site["site"]} routine', site['routine'])
        begin = int(site['routine']['rva'], 16)
        offset = f'{at - begin:#x}'
        if not begin <= at <= begin + site['routine']['size'] - CASCADE_GATE_CALL_LENGTH:
            raise SystemExit(f'{build}.modifier_cascade_gate: site {site["site"]} lies outside its routine')
        if not any(e['kind'] == 'call' and e['offset'] == offset and e['target'] == gate['cascade']['rva']
                   for e in site['routine']['externals']):
            raise SystemExit(f'{build}.modifier_cascade_gate: site {site["site"]} is not a call of the cascade routine')
        if not any(e['kind'] == 'call' and e['target'] == gate['enqueue']['rva'] for e in site['routine']['externals']):
            raise SystemExit(f'{build}.modifier_cascade_gate: the routine of site {site["site"]} never enqueues a node')
        if not site.get('evidence'):
            raise SystemExit(f'{build}.modifier_cascade_gate: site {site["site"]} needs the evidence of which node it invalidates')
        if at in seen:
            raise SystemExit(f'{build}.modifier_cascade_gate: duplicate site {site["site"]}')
        seen.add(at)


def cascade_gate_literal(ident, manifest, mask, lines):
    if not mask & FEATURES['modifier_cascade_gate']:
        return '{}'
    g = manifest['modifier_cascade_gate']
    sites = gui_sites_literal(ident, 'cascade_gate_sites', g['sites'], lines)
    routine = lambda r: f'{{{r["rva"]},{r["size"]},"{r["sha256"]}"}}'
    return ('{' + ','.join([routine(g[name]) for name in CASCADE_GATE_ROUTINES] + [g[name] for name in CASCADE_GATE_FIELDS] +
                           [str(g['call_length']), sites]) + '}')


# Colony monthly batch: the pass, the rebuild, the cached-values routine and the flush, which the DLL hooks;
# the clear and invalidate routines it calls; the routine that holds the pass's one call; the colony fields; and the
# reviewed call sites, each a call of the routine named beside its list. tools/colony_monthly_batch.py checks them
# against the instructions. src/colony_batch.hpp holds the limit.
COLONY_BATCH_ROUTINES = ('monthly_pass', 'rebuild', 'cached_values', 'flush', 'clear', 'invalidate', 'pass_caller')
COLONY_BATCH_FIELDS = ('colony_node', 'colony_modifier', 'colony_flags')
COLONY_BATCH_SITE_LISTS = (('cached_sites', 'cached_values'), ('group_sites', 'rebuild'))
COLONY_BATCH_MAX_SITES = 4
COLONY_BATCH_CALL_LENGTH = 5


def check_colony_batch(build, batch):
    name = f'{build}.colony_monthly_batch'
    for routine in COLONY_BATCH_ROUTINES:
        check_routine(f'{name}.{routine}', batch[routine])
    if len({batch[routine]['rva'] for routine in COLONY_BATCH_ROUTINES}) != len(COLONY_BATCH_ROUTINES):
        raise SystemExit(f'{name}: the routines must differ')
    field = {key: hexnum(batch[key], f'{name}.{key}') for key in COLONY_BATCH_FIELDS}
    if any(value % 4 for value in field.values()) or len(set(field.values())) != len(field):
        raise SystemExit(f'{name}: the colony fields are distinct and 4-byte aligned')
    if not isinstance(batch['clear_node_bit'], int) or not 0 <= batch['clear_node_bit'] < 32:
        raise SystemExit(f'{name}.clear_node_bit: a bit of the 32-bit flag word')
    if batch['call_length'] != COLONY_BATCH_CALL_LENGTH:
        raise SystemExit(f'{name}: a reviewed site is a {COLONY_BATCH_CALL_LENGTH}-byte call')
    pass_call, caller = hexnum(batch['pass_call'], f'{name}.pass_call'), batch['pass_caller']
    if not any(e['kind'] == 'call' and int(e['offset'], 16) == pass_call - int(caller['rva'], 16) and
               int(e['target'], 16) == int(batch['monthly_pass']['rva'], 16) for e in caller['externals']):
        raise SystemExit(f'{name}: pass_call is not a call of the pass inside pass_caller')
    for sites_key, callee in COLONY_BATCH_SITE_LISTS:
        sites = batch[sites_key]
        if not 1 <= len(sites) <= COLONY_BATCH_MAX_SITES:
            raise SystemExit(f'{name}.{sites_key}: 1 to {COLONY_BATCH_MAX_SITES} reviewed call sites')
        seen = set()
        for site in sites:
            at = hexnum(site['site'], f'{name}.{sites_key} site')
            check_routine(f'{name}.{sites_key} site {site["site"]} routine', site['routine'])
            begin = int(site['routine']['rva'], 16)
            if not begin <= at <= begin + site['routine']['size'] - COLONY_BATCH_CALL_LENGTH:
                raise SystemExit(f'{name}.{sites_key}: site {site["site"]} lies outside its routine')
            if not any(e['kind'] == 'call' and int(e['offset'], 16) == at - begin and
                       int(e['target'], 16) == int(batch[callee]['rva'], 16) for e in site['routine']['externals']):
                raise SystemExit(f'{name}.{sites_key}: site {site["site"]} is not a call of the {callee} routine')
            if not site.get('evidence'):
                raise SystemExit(f'{name}.{sites_key}: site {site["site"]} needs the evidence of what it refreshes')
            if at in seen:
                raise SystemExit(f'{name}.{sites_key}: duplicate site {site["site"]}')
            seen.add(at)


def colony_batch_literal(ident, manifest, mask, lines):
    if not mask & FEATURES['colony_monthly_batch']:
        return '{}'
    b = manifest['colony_monthly_batch']
    cached = gui_sites_literal(ident, 'colony_batch_cached_sites', b['cached_sites'], lines)
    group = gui_sites_literal(ident, 'colony_batch_group_sites', b['group_sites'], lines)
    routine = lambda r: f'{{{r["rva"]},{r["size"]},"{r["sha256"]}"}}'
    return ('{' + ','.join([routine(b[name]) for name in COLONY_BATCH_ROUTINES] + [b[name] for name in COLONY_BATCH_FIELDS] +
                           [str(b['clear_node_bit']), str(b['call_length']), cached, group]) + '}')




# Flag scan (feature flag_simd): the has-flag trigger's evaluator, hooked, and the trigger and container fields the
# hook reads, in FlagScanLayout's order. tools/flag_scan.py reads every one from the instructions.
FLAG_SCAN_ROUTINES = ('has_flag',)
FLAG_SCAN_FIELDS = ('trigger_dynamic', 'trigger_flag', 'trigger_get_flags', 'flags_ids', 'flags_count')


def check_flag_scan(build, scan):
    name = f'{build}.flag_scan'
    for routine in FLAG_SCAN_ROUTINES:
        check_routine(f'{name}.{routine}', scan[routine])
    field = {key: hexnum(scan[key], f'{name}.{key}') for key in FLAG_SCAN_FIELDS}
    if field['trigger_get_flags'] % 8 or field['trigger_dynamic'] % 8 or field['flags_ids'] % 8:
        raise SystemExit(f'{name}: a pointer, a quad word and a table offset are 8-byte aligned')
    if field['trigger_flag'] % 2 or field['flags_count'] % 4:
        raise SystemExit(f'{name}: the flag id is 2-byte aligned and the count 4-byte aligned')
    if field['flags_ids'] == field['flags_count'] or field['trigger_dynamic'] == field['trigger_flag']:
        raise SystemExit(f'{name}: the fields of one object must differ')
    if not scan.get('evidence'):
        raise SystemExit(f'{name}: needs the evidence of what the evaluator is')


def flag_scan_literal(manifest, mask):
    if not mask & FEATURES['flag_simd']:
        return '{}'
    s = manifest['flag_scan']
    routine = lambda r: f'{{{r["rva"]},{r["size"]},"{r["sha256"]}"}}'
    return '{' + ','.join([routine(s[name]) for name in FLAG_SCAN_ROUTINES] + [s[name] for name in FLAG_SCAN_FIELDS]) + '}'


# AI weight cache: the weight factor routine and the country AI update, which the DLL hooks, the scope
# constructor its scope layout was read from, the scope table every plain scope starts with, and the scope fields, in
# AiWeightLayout's order. tools/ai_weight_cache.py reads every one from the instructions. src/ai_weight_cache.hpp
# holds the limit.
AI_WEIGHT_ROUTINES = ('weight_factor', 'country_update', 'scope_constructor')
AI_WEIGHT_FIELDS = ('scope_table', 'scope_identity', 'scope_identity_size', 'scope_root', 'scope_from', 'scope_previous',
                    'scope_targets', 'scope_parameter_count')
AI_WEIGHT_IDENTITY_LIMIT = 32


def check_ai_weight(build, cache, mask):
    name = f'{build}.ai_weight_cache'
    if not mask & FEATURES['weekly_ai']:
        raise SystemExit(f'{name}: needs weekly AI qualified (its country update and planner)')
    for routine in AI_WEIGHT_ROUTINES:
        check_routine(f'{name}.{routine}', cache[routine])
    if len({cache[routine]['rva'] for routine in AI_WEIGHT_ROUTINES}) != len(AI_WEIGHT_ROUTINES):
        raise SystemExit(f'{name}: the routines must differ')
    field = {key: hexnum(cache[key], f'{name}.{key}') for key in AI_WEIGHT_FIELDS}
    if not 0 < field['scope_identity_size'] <= AI_WEIGHT_IDENTITY_LIMIT:
        raise SystemExit(f'{name}.scope_identity_size: 1 to {AI_WEIGHT_IDENTITY_LIMIT} bytes')
    pointers = [field[key] for key in ('scope_root', 'scope_from', 'scope_previous', 'scope_targets')]
    if any(value % 8 for value in pointers) or len(set(pointers)) != len(pointers) or field['scope_parameter_count'] % 4:
        raise SystemExit(f'{name}: the links and the targets are distinct 8-byte aligned pointers, the count is 4-byte aligned')
    identity_end = field['scope_identity'] + field['scope_identity_size']
    if field['scope_identity'] < 8 or identity_end > min(pointers) or field['scope_parameter_count'] < max(pointers) + 8:
        raise SystemExit(f'{name}: the identity lies after the table and before the links, the parameter count after them')
    if not any(e['kind'] == 'rip' and int(e['target'], 16) == field['scope_table'] for e in cache['scope_constructor']['externals']):
        raise SystemExit(f'{name}: the scope constructor does not name the scope table')
    if not cache.get('evidence'):
        raise SystemExit(f'{name}: needs the evidence of what the routines are')


def ai_weight_literal(manifest, mask):
    if not mask & FEATURES['ai_weight_cache']:
        return '{}'
    c = manifest['ai_weight_cache']
    routine = lambda r: f'{{{r["rva"]},{r["size"]},"{r["sha256"]}"}}'
    return '{' + ','.join([routine(c[name]) for name in AI_WEIGHT_ROUTINES] + [c[name] for name in AI_WEIGHT_FIELDS]) + '}'


# Logistics class cache (src/logistics_cache.hpp): its routines, the site, and the fields in
# LogisticsCacheLayout's order. tools/logistics_cache.py reads every one from the instructions.
LOGISTICS_ROUTINES = ('class_routine', 'kernel', 'driver')
LOGISTICS_FIELDS = ('movement_offset', 'docked_test', 'dock_state', 'dock_state_value', 'modifier_container', 'modifier_id',
                    'modifier_value', 'docked_global', 'location_offset', 'location_slot', 'system_registry_global',
                    'location_system_id', 'system_id', 'null_system_global', 'system_owner_id', 'null_country_global',
                    'fleet_owner_id')
LOGISTICS_GLOBALS = ('docked_global', 'system_registry_global', 'null_system_global', 'null_country_global')


def check_logistics(build, cache, mask, manifest):
    name = f'{build}.logistics_class_cache'
    if not mask & FEATURES['weekly_ai']:
        raise SystemExit(f'{name}: needs weekly AI qualified (its country registry and id)')
    for r in LOGISTICS_ROUTINES:
        check_routine(f'{name}.{r}', cache[r])
    kernel = cache['kernel']
    site = hexnum(cache['site'], f'{name}.site')
    if not hexnum(kernel['rva'], 'kernel') + 5 <= site <= hexnum(kernel['rva'], 'kernel') + kernel['size']:
        raise SystemExit(f'{name}.site must lie inside the kernel')
    traced = {t['id']: t['rva'] for t in manifest['fleet_trace']['targets']}
    if traced.get(114) != kernel['rva']:
        raise SystemExit(f'{name}.kernel must be fleet trace task 114')
    for key in LOGISTICS_GLOBALS:
        if hexnum(cache[key], f'{name}.{key}') % 8:
            raise SystemExit(f'{name}.{key}: a pointer global is 8-byte aligned')
    if not isinstance(cache['dock_state_value'], int) or not 0 <= cache['dock_state_value'] <= 255:
        raise SystemExit(f'{name}.dock_state_value must be a byte')
    if hexnum(cache['location_slot'], f'{name}.location_slot') % 8:
        raise SystemExit(f'{name}.location_slot: a vtable slot is 8-byte aligned')
    for key in ('location_system_id', 'system_id', 'system_owner_id', 'fleet_owner_id'):
        if hexnum(cache[key], f'{name}.{key}') % 4:
            raise SystemExit(f'{name}.{key}: a 32-bit id is 4-byte aligned')
    if not cache.get('evidence'):
        raise SystemExit(f'{name} needs its evidence')


def logistics_literal(manifest, mask):
    if not mask & FEATURES['logistics_class_cache']:
        return '{}'
    c = manifest['logistics_class_cache']
    routine = lambda r: f'{{{r["rva"]},{r["size"]},"{r["sha256"]}"}}'
    values = [str(c[k]) if isinstance(c[k], int) else c[k] for k in LOGISTICS_FIELDS]
    return '{' + ','.join([routine(c[name]) for name in LOGISTICS_ROUTINES] + [c['site']] + values) + '}'


# Path cache (src/path_cache.hpp): one detour on the general path request serves both features. Its
# routines, the fields in PathCacheLayout's order and the two site lists; tools/path_cache.py reads every one from the
# instructions.
PATH_CACHE_FEATURES = ('path_day_cache', 'cursor_eta_throttle', 'route_line_throttle')
PATH_CACHE_ROUTINES = ('request', 'context', 'insert', 'builder', 'owner_changed')
PATH_CACHE_FIELDS = ('out_count_offset', 'vector_offset', 'vector_count_offset', 'vector_data_offset', 'vector_capacity_offset',
                     'waypoint_size', 'position_offset', 'position_size', 'system_id_offset', 'fleet_id_offset', 'valid_slot',
                     'context_size', 'context_owner_offset')
PATH_CACHE_MAX_SITES = 64  # src/gui_cache.hpp, GuiSites::capacity
# path_keep_days: its routines, the live routines and the fields, in PathCacheLayout's order (tools/path_keep.py).
PATH_KEEP_ROUTINES = ('params', 'rebuild_nodes', 'rebuild_systems', 'rebuild_relations', 'storm_add', 'storm_remove', 'load_fixup')
PATH_KEEP_FIELDS = ('params_size', 'fleet_valid_object', 'fleet_valid_slot', 'nodes_data', 'nodes_count', 'systems_data',
                    'systems_count', 'relations_data', 'relations_count', 'intel_data', 'intel_count', 'memory_data',
                    'memory_count', 'memory_entry_size', 'flags_object', 'flags_offset')
PATH_KEEP_GLOBALS = ('intel_global_rva', 'system_rule_rva', 'storm_table_rva')
PATH_KEEP_MAX_LIVE = 16  # src/build_adapter.hpp, PathCacheLayout::max_live


def check_path_cache(build, cache, mask):
    name = f'{build}.path_cache'
    if not mask & FEATURES['weekly_ai']:
        raise SystemExit(f'{name}: needs weekly AI qualified (its game date and the human test)')
    for r in PATH_CACHE_ROUTINES:
        check_routine(f'{name}.{r}', cache[r])
    if len({cache[r]['rva'] for r in PATH_CACHE_ROUTINES}) != len(PATH_CACHE_ROUTINES):
        raise SystemExit(f'{name}: the five routines must differ')
    calls = [e['target'] for e in cache['request']['externals'] if e['kind'] == 'call']
    if cache['context']['rva'] not in calls or cache['insert']['rva'] not in calls:
        raise SystemExit(f'{name}: the request must call the context builder and the append the hook uses')
    v = {k: hexnum(cache[k], f'{name}.{k}') for k in PATH_CACHE_FIELDS}
    if v['vector_offset'] + v['vector_count_offset'] != v['out_count_offset']:
        raise SystemExit(f'{name}: the count of the waypoint vector must be the count of the out path')
    if not 0 < v['position_size'] <= 0x20 or not 0 < v['context_size'] <= 0x40 or not 0 < v['waypoint_size'] <= 0x40:
        raise SystemExit(f'{name}: a position fits 0x20 bytes, a context 0x40 and a waypoint 0x40 (src/path_cache.cpp)')
    if v['context_owner_offset'] % 8 or v['context_owner_offset'] + 8 > v['context_size'] or v['valid_slot'] % 8:
        raise SystemExit(f'{name}: the context owner is an aligned pointer inside the context; a vtable slot is aligned')
    if not 50 <= cache['eta_max_age_ms'] <= 2000 or not 1 <= cache['max_waypoints'] <= 4096:
        raise SystemExit(f'{name}: eta_max_age_ms 50 to 2000, max_waypoints 1 to 4096')
    check_gui_sites(build, 'path_cache', [dict(s, evidence='fleet site') for s in cache['sites']], PATH_CACHE_MAX_SITES)
    if len(cache['eta_sites']) != 1:
        raise SystemExit(f'{name}: exactly one ETA site')
    check_gui_sites(build, 'path_cache', [dict(s, evidence='ETA site') for s in cache['eta_sites']], 1)
    if {s['site'] for s in cache['sites']} & {s['site'] for s in cache['eta_sites']}:
        raise SystemExit(f'{name}: a site is either a fleet site or the ETA site')
    if not cache.get('evidence'):
        raise SystemExit(f'{name} needs its evidence')
    if mask & FEATURES['path_keep_days']:
        check_path_keep(build, cache, mask)
    if mask & FEATURES['route_line_throttle']:
        route = cache['route_sites']
        if len(route) != 2 or not {s['site'] for s in route} <= {s['site'] for s in cache['sites']}:
            raise SystemExit(f'{name}: route_line_throttle needs two route sites, each a fleet site')
        check_gui_sites(build, 'path_cache', [dict(s, evidence='route site') for s in route], 2)
        if not cache['evidence'].get('route'):
            raise SystemExit(f'{name}: the route sites need their evidence')


def check_path_keep(build, cache, mask):
    name = f'{build}.path_cache (path_keep_days)'
    if not mask & FEATURES['path_day_cache']:
        raise SystemExit(f'{name}: needs path_day_cache qualified (it extends its key)')
    for r in PATH_KEEP_ROUTINES:
        check_routine(f'{name}.{r}', cache[r])
    if not 1 <= len(cache['live']) <= PATH_KEEP_MAX_LIVE:
        raise SystemExit(f'{name}: 1 to {PATH_KEEP_MAX_LIVE} live routines')
    for k, r in enumerate(cache['live']):
        check_routine(f'{name}.live[{k}]', r)
    hooked = [cache[r]['rva'] for r in PATH_KEEP_ROUTINES[1:]] + [r['rva'] for r in cache['live']]
    named = [cache[r]['rva'] for r in PATH_CACHE_ROUTINES]
    if len(set(hooked)) != len(hooked) or set(hooked) & set(named) or cache['params']['rva'] in hooked:
        raise SystemExit(f'{name}: every hooked routine is hooked once, and none is a an earlier change routine or the parameter builder')
    v = {k: hexnum(cache[k], f'{name}.{k}') for k in PATH_KEEP_FIELDS + PATH_KEEP_GLOBALS}
    if not 0 < v['params_size'] <= 0x40 or v['fleet_valid_slot'] % 8 or not v['memory_entry_size']:
        raise SystemExit(f'{name}: parameters fit 0x40 bytes (src/path_cache.cpp); the validity slot is aligned; entries have a size')
    for table in ('nodes', 'systems', 'relations', 'intel', 'memory'):
        if v[f'{table}_data'] % 8 or v[f'{table}_count'] % 4:
            raise SystemExit(f'{name}: the {table} table is an aligned pointer and a dword count')
    for table in ('nodes', 'systems', 'relations', 'intel'):
        if v[f'{table}_count'] != v[f'{table}_data'] + 0xc:
            raise SystemExit(f'{name}: the {table} table is an engine vector (count 0xc after the data pointer)')
    if not isinstance(cache['intel_override_bit'], int) or not 0 <= cache['intel_override_bit'] < 64:
        raise SystemExit(f'{name}: intel_override_bit 0 to 63')
    if not cache['evidence'].get('keep'):
        raise SystemExit(f'{name} needs its evidence')


def path_cache_literal(ident, manifest, mask, lines):
    if not mask & sum(FEATURES[f] for f in PATH_CACHE_FEATURES):
        return '{}'
    c = manifest['path_cache']
    routine = lambda r: f'{{{r["rva"]},{r["size"]},"{r["sha256"]}"}}'
    sites = gui_sites_literal(ident, 'path_sites', c['sites'], lines)
    eta = gui_sites_literal(ident, 'path_eta_sites', c['eta_sites'], lines)
    values = [c[k] for k in PATH_CACHE_FIELDS] + [str(c['eta_max_age_ms']), str(c['max_waypoints'])]
    keep = []
    if mask & (FEATURES['path_keep_days'] | FEATURES['route_line_throttle']):
        lines.append(f'inline constexpr Routine {ident}_path_live[]={{')
        lines += [f'    {routine(r)},' for r in c['live']]
        lines.append('};')
        keep = ([routine(c[name]) for name in PATH_KEEP_ROUTINES] + [f'{ident}_path_live', str(len(c['live']))] +
                [c[k] for k in PATH_KEEP_FIELDS] + [str(c['intel_override_bit'])] + [c[k] for k in PATH_KEEP_GLOBALS])
    if mask & FEATURES['route_line_throttle']:
        keep.append(gui_sites_literal(ident, 'path_route_sites', c['route_sites'], lines))
    return '{' + ','.join([routine(c[name]) for name in PATH_CACHE_ROUTINES] + values + [sites, eta] + keep) + '}'


# Rule cache (feature rule_cache): the game rule evaluator, hooked. It lives inside the AI weight cache's country AI
# update window, so it needs that feature's data. tools/ai_update_caches.py reads the facts from the instructions.
AI_UPDATE_CACHE_ROUTINES = ('game_rule',)
AI_UPDATE_CACHE_FIELDS = ('rule_trigger', 'rule_evaluate_slot', 'script_profiler_flag')


def check_ai_update_caches(build, caches, mask):
    name = f'{build}.ai_update_caches'
    if not mask & FEATURES['ai_weight_cache']:
        raise SystemExit(f'{name}: needs the AI weight cache qualified (its country AI update window and scope key)')
    for routine in AI_UPDATE_CACHE_ROUTINES:
        check_routine(f'{name}.{routine}', caches[routine])
    field = {key: hexnum(caches[key], f'{name}.{key}') for key in AI_UPDATE_CACHE_FIELDS}
    if field['rule_trigger'] % 8 or field['rule_evaluate_slot'] % 8:
        raise SystemExit(f'{name}: the trigger object and its virtual are 8-byte aligned')
    if not any(e['kind'] == 'rip' and int(e['target'], 16) == field['script_profiler_flag'] for e in caches['game_rule']['externals']):
        raise SystemExit(f'{name}: the game rule evaluator does not read the script profiler flag')
    if not caches.get('evidence'):
        raise SystemExit(f'{name}: needs the evidence of what the evaluator is')


# AI fixes on mid-routine hooks: each run's routine, site and reviewed bytes, and the fields the
# handlers read; tools/ai_mid_fixes.py proves every value from the instructions.
AI_MID_FEATURES = ('ai_colony_ships', 'ai_construction_ships', 'ai_boss_threat_floor', 'ai_opportunist_wars',
                   'ai_war_plan_check')
OPPORTUNIST_FIELDS = ('target_slot', 'war_count', 'wars', 'personality', 'opportunist_flag', 'country_id', 'war_id',
                      'attackers', 'defenders', 'member_stride', 'member_id', 'power')
OPPORTUNIST_GLOBALS = ('war_db', 'country_db', 'null_country', 'null_war')


def check_mid_site(name, record, length):
    check_routine(name + '.routine', record['routine'])
    site, start = int(record['site'], 16), int(record['routine']['rva'], 16)
    original = bytes.fromhex(record['original'])
    if len(original) != length or not start <= site <= start + record['routine']['size'] - length:
        raise SystemExit(f'{name}: the run must be {length} bytes inside its routine')


def check_ai_mid_fixes(build, fixes, mask):
    name = f'{build}.ai_mid_fixes'
    if mask & FEATURES['weekly_ai'] == 0:
        raise SystemExit(f'{name}: needs weekly_ai qualified (the game date)')
    check_mid_site(name + '.colony', fixes['colony'], 6)
    for key in ('ships_offset', 'fleet_id_offset'):
        hexnum(fixes['colony'][key], f'{name}.colony.{key}')
    c = fixes['construction']
    check_routine(name + '.construction.build_station', c['build_station'])
    hexnum(c['define'], f'{name}.construction.define')
    if [l['register'] for l in c['loads']] != ['r10', 'r8']:
        raise SystemExit(f'{name}.construction.loads: the outpost load into r10, the station load into r8')
    for i, load in enumerate(c['loads']):
        check_mid_site(f'{name}.construction.loads[{i}]', load, 7)
    b = fixes['boss']
    check_mid_site(name + '.boss', b, 8)
    check_routine(name + '.boss.getter', b['getter'])
    for key in ('resume', 'define', 'cached_power_offset'):
        hexnum(b[key], f'{name}.boss.{key}')
    o = fixes['opportunist']
    check_mid_site(name + '.opportunist', o, 15)
    for key in ('join',) + OPPORTUNIST_FIELDS + OPPORTUNIST_GLOBALS:
        hexnum(o[key], f'{name}.opportunist.{key}')
    w = fixes['war_plan']
    for key in ('score', 'factory', 'destroy', 'init', 'possible'):
        check_routine(f'{name}.war_plan.{key}', w[key])
    check_mid_site(name + '.war_plan.refresh', w['refresh'], 15)
    for key in ('relation_country', 'country_id', 'country_db', 'declare_war', 'vtable', 'ai_flags', 'preparing', 'need_refresh'):
        hexnum(w[key], f'{name}.war_plan.{key}')


def ai_mid_fixes_literal(manifest, mask):
    if not mask & sum(FEATURES[f] for f in AI_MID_FEATURES):
        return '{}'
    f = manifest['ai_mid_fixes']
    routine = lambda r: f'{{{r["rva"]},{r["size"]},"{r["sha256"]}"}}'
    site = lambda s: ('{' + routine(s['routine']) + f',{s["site"]},{len(bytes.fromhex(s["original"]))},{{' +
                      ','.join(f'0x{b:02x}' for b in bytes.fromhex(s['original'])) + '}}')
    registers = dict(r8=8, r10=10)
    c, b = f['construction'], f['boss']
    return ('{' + ','.join([site(f['colony']), f['colony']['ships_offset'], f['colony']['fleet_id_offset'],
                            routine(c['build_station']), '{' + ','.join(site(l) for l in c['loads']) + '}',
                            '{' + ','.join(str(registers[l['register']]) for l in c['loads']) + '}', c['define'],
                            site(b), b['resume'], b['define'], b['cached_power_offset'], routine(b['getter']),
                            site(f['opportunist']), f['opportunist']['join']] +
                           [f['opportunist'][k] for k in OPPORTUNIST_FIELDS + OPPORTUNIST_GLOBALS] +
                           [routine(f['war_plan'][k]) for k in ('score', 'factory', 'destroy', 'init', 'possible')] +
                           [site(f['war_plan']['refresh'])] +
                           [f['war_plan'][k] for k in ('relation_country', 'country_id', 'country_db', 'declare_war', 'vtable',
                                                        'ai_flags', 'preparing', 'need_refresh')]) + '}')


# AI build plan: the walk, its two runs and the fields the handlers read; tools/ai_build_plan.py proves
# every value from the instructions.
AI_BUILD_PLAN_FEATURES = ('ai_build_plan_keep', 'ai_build_plan_skip')
AI_BUILD_PLAN_ROUTINES = ('walk', 'clear', 'check', 'resolve_colony', 'has_queued', 'create_plan')
AI_BUILD_PLAN_FIELDS = ('strategy', 'plan', 'array_data', 'array_count', 'item_size', 'frame_slot', 'null_buildable',
                        'colony_check_object', 'colony_check_slot')


def check_ai_build_plan(build, plan):
    name = f'{build}.ai_build_plan'
    for key in AI_BUILD_PLAN_ROUTINES:
        check_routine(f'{name}.{key}', plan[key])
    walk = plan['walk']
    start, end = int(walk['rva'], 16), int(walk['rva'], 16) + walk['size']
    for key, length, targets in (('keep', 10, ('resume',)), ('skip', 6, ('passed', 'failed'))):
        check_mid_site(f'{name}.{key}', dict(plan[key], routine=walk), length)
        for target in targets:
            hexnum(plan[key][target], f'{name}.{key}.{target}')
            if not start <= int(plan[key][target], 16) < end:
                raise SystemExit(f'{name}.{key}.{target}: must lie inside the walk')
    for key in AI_BUILD_PLAN_FIELDS:
        hexnum(plan[key], f'{name}.{key}')
    if int(plan['item_size'], 16) != 16:
        raise SystemExit(f'{name}: the plan items are 16 bytes')
    for callee in ('resolve_colony', 'clear'):
        if not any(e['kind'] == 'call' and e['target'] == plan[callee]['rva'] for e in walk['externals']):
            raise SystemExit(f'{name}: the walk does not call {callee}')


def ai_build_plan_literal(manifest, mask):
    if not mask & sum(FEATURES[f] for f in AI_BUILD_PLAN_FEATURES):
        return '{}'
    p = manifest['ai_build_plan']
    routine = lambda r: f'{{{r["rva"]},{r["size"]},"{r["sha256"]}"}}'
    site = lambda s: ('{' + routine(p['walk']) + f',{s["site"]},{len(bytes.fromhex(s["original"]))},{{' +
                      ','.join(f'0x{b:02x}' for b in bytes.fromhex(s['original'])) + '}}')
    return ('{' + ','.join([routine(p[k]) for k in AI_BUILD_PLAN_ROUTINES] +
                           [site(p['keep']), p['keep']['resume'], site(p['skip']), p['skip']['passed'], p['skip']['failed']] +
                           [p[k] for k in AI_BUILD_PLAN_FIELDS]) + '}')


# Numeric fixes: AddResource and its two in-place patches; tools/numeric_fixes.py proves them.
def check_numeric_fixes(build, fixes, longest):
    name = f'{build}.numeric_fixes.resource_amount'
    r = fixes['resource_amount']
    check_routine(name + '.routine', r['routine'])
    start = int(r['routine']['rva'], 16)
    if len(r['patches']) != 2:
        raise SystemExit(f'{name}: two patches')
    for i, p in enumerate(r['patches']):
        site = hexnum(p['site'], f'{name}.patches[{i}].site')
        original, patched = bytes.fromhex(p['original']), bytes.fromhex(p['patched'])
        if not 0 < len(original) == len(patched) <= longest or not start <= site <= start + r['routine']['size'] - len(original):
            raise SystemExit(f'{name}.patches[{i}]: same-length bytes (at most {longest}) inside the routine')


def numeric_fixes_literal(manifest, mask):
    if not mask & FEATURES['numeric_resource_amount']:
        return '{}'
    r = manifest['numeric_fixes']['resource_amount']
    routine = f'{{{r["routine"]["rva"]},{r["routine"]["size"]},"{r["routine"]["sha256"]}"}}'
    byte_rows = lambda key: '{' + ','.join('{' + ','.join(f'0x{b:02x}' for b in bytes.fromhex(p[key])) + '}' for p in r['patches']) + '}'
    return ('{' + routine + ',{' + ','.join(p['site'] for p in r['patches']) + '},{' +
            ','.join(str(len(bytes.fromhex(p['original']))) for p in r['patches']) + '},' + byte_rows('original') + ',' +
            byte_rows('patched') + '}')


# Pulse spread (backlog C7): the routines and call sites tools/pulse_spread.py proves.
PULSE_ROUTINES = ('monthly_update', 'yearly_update', 'daily_update', 'runner', 'scope_ctor', 'scope_reset',
                  'scope_deleting_dtor', 'scope_dtor', 'random', 'daily_callee')
PULSE_FIELDS = ('on_action_db_global', 'monthly_slot', 'yearly_slot', 'country_type_offset', 'country_type_flags_offset',
                'pulse_flag_shift', 'scope_size', 'scope_type_offset', 'scope_id_offset', 'scope_country_type', 'random_file',
                'random_line', 'daily_argument_offset')
PULSE_SITES = (('monthly', 'monthly_update', 'runner'), ('yearly', 'yearly_update', 'runner'), ('daily', 'daily_update', 'daily_callee'))


def check_pulse_spread(build, p, mask):
    name = f'{build}.pulse_spread'
    if mask & FEATURES['weekly_ai'] == 0:
        raise SystemExit(f'{name}: needs weekly_ai qualified (the game date and the country registry)')
    for key in PULSE_ROUTINES:
        check_routine(f'{name}.{key}', p[key])
    for key in PULSE_FIELDS:
        hexnum(p[key], f'{name}.{key}')
    if int(p['scope_size'], 16) > 0x200:
        raise SystemExit(f'{name}: the scope must fit the 0x200-byte buffer of the fire')
    for site, routine, callee in PULSE_SITES:
        s, r = p[site], p[routine]
        at, original = hexnum(s['site'], f'{name}.{site}.site'), bytes.fromhex(s['original'])
        start = int(r['rva'], 16)
        if len(original) != 5 or original[0] != 0xe8 or not start <= at <= start + r['size'] - 5:
            raise SystemExit(f'{name}.{site}: a 5-byte call inside {routine}')
        if hexnum(s['resume'], f'{name}.{site}.resume') != at + 5:
            raise SystemExit(f'{name}.{site}: the return address follows the call')
        if at + 5 + int.from_bytes(original[1:], 'little', signed=True) != int(p[callee]['rva'], 16):
            raise SystemExit(f'{name}.{site}: the call does not reach {callee}')
        if not any(e['kind'] == 'call' and e['target'] == p[callee]['rva'] and int(e['offset'], 16) == at - start for e in r['externals']):
            raise SystemExit(f'{name}.{site}: not among the calls of {routine}')


def pulse_spread_literal(manifest, mask):
    if not mask & FEATURES['pulse_spread']:
        return '{}'
    p = manifest['pulse_spread']
    routine = lambda r: f'{{{r["rva"]},{r["size"]},"{r["sha256"]}"}}'
    site = lambda s: '{' + s['site'] + ',{' + ','.join(f'0x{b:02x}' for b in bytes.fromhex(s['original'])) + '},' + s['resume'] + '}'
    return ('{' + ','.join([routine(p[k]) for k in PULSE_ROUTINES] + [site(p[k]) for k, _, _ in PULSE_SITES] +
                           [p[k] for k in PULSE_FIELDS]) + '}')


# AI threat day cache (backlog C8): the threat sum and its AI call sites; tools/threat_cache.py proves them.
THREAT_SITE_CAPACITY = 16


def check_threat_cache(build, t, mask):
    name = f'{build}.ai_threat_day_cache'
    if mask & FEATURES['weekly_ai'] == 0:
        raise SystemExit(f'{name}: needs weekly_ai qualified (the game date and the AI test)')
    check_routine(name + '.threat', t['threat'])
    for key in ('fleet_estimate', 'lookup', 'system_id_offset'):
        hexnum(t[key], f'{name}.{key}')
    trigger = hexnum(t['trigger']['site'], f'{name}.trigger.site')
    if not 0 < len(t['sites']) <= THREAT_SITE_CAPACITY:
        raise SystemExit(f'{name}: 1 to {THREAT_SITE_CAPACITY} AI call sites')
    threat = int(t['threat']['rva'], 16)
    for i, s in enumerate(t['sites']):
        what = f'{name}.sites[{i}]'
        check_routine(what + '.routine', s['routine'])
        at, original = hexnum(s['site'], what + '.site'), bytes.fromhex(s['original'])
        start = int(s['routine']['rva'], 16)
        if at == trigger or len(original) != 5 or original[0] != 0xe8 or not start <= at <= start + s['routine']['size'] - 5:
            raise SystemExit(f'{what}: a 5-byte call inside its routine, not the trigger')
        if at + 5 + int.from_bytes(original[1:], 'little', signed=True) != threat:
            raise SystemExit(f'{what}: the call does not reach the threat sum')


def threat_cache_literal(manifest, mask):
    if not mask & FEATURES['ai_threat_day_cache']:
        return '{}'
    t = manifest['ai_threat_day_cache']
    routine = lambda r: f'{{{r["rva"]},{r["size"]},"{r["sha256"]}"}}'
    site = lambda s: ('{' + s['site'] + ',{' + ','.join(f'0x{b:02x}' for b in bytes.fromhex(s['original'])) + '},' +
                      routine(s['routine']) + '}')
    return ('{' + routine(t['threat']) + ',' + t['system_id_offset'] + ',' + t['trigger']['site'] + ',{' +
            ','.join(site(s) for s in t['sites']) + '},' + str(len(t['sites'])) + '}')


# Galaxy map off-screen skip (C9): the system entry's prepare (hooked), its update's stagger run (a mid-routine
# hook with two continuations), and the routines and fields the on-screen test uses; tools/galaxy_offscreen.py proves them.
GALAXY_OFFSCREEN_ROUTINES = ('prepare', 'update', 'onscreen', 'direction', 'projection')
GALAXY_OFFSCREEN_FIELDS = ('refresh_offset', 'frame_global', 'frame_object_offset', 'frame_counter_offset', 'system_id_offset',
                           'view_global', 'camera_slot', 'camera_position_offset', 'entry_position_offset', 'renderer_global',
                           'viewport_object_offset', 'viewport_size_offset')


def check_galaxy_offscreen(build, g):
    name = f'{build}.galaxy_offscreen_skip'
    for key in GALAXY_OFFSCREEN_ROUTINES:
        check_routine(f'{name}.{key}', g[key])
    for key in GALAXY_OFFSCREEN_FIELDS:
        hexnum(g[key], f'{name}.{key}')
    update = g['update']
    start, end = int(update['rva'], 16), int(update['rva'], 16) + update['size']
    run = g['run']
    site, original = hexnum(run['site'], f'{name}.run.site'), bytes.fromhex(run['original'])
    if run['length'] != len(original) or not 5 <= len(original) <= 16 or not start <= site <= end - len(original):
        raise SystemExit(f'{name}.run: 5 to 16 reviewed bytes inside the update')
    if hexnum(g['due'], f'{name}.due') != site + len(original) or not site < hexnum(g['skip'], f'{name}.skip') < end:
        raise SystemExit(f'{name}: the due continuation follows the run and the skip lies inside the update')
    onscreen = g['onscreen']
    for callee in ('direction', 'projection'):
        if not any(e['kind'] == 'call' and e['target'] == g[callee]['rva'] for e in onscreen['externals']):
            raise SystemExit(f'{name}: the on-screen routine does not call the {callee}')
    for key in ('view_global', 'renderer_global'):
        if not any(e['kind'] == 'rip' and e['target'] == g[key] for e in onscreen['externals']):
            raise SystemExit(f'{name}: the on-screen routine does not read the {key}')
    if not any(e['kind'] == 'rip' and e['target'] == g['frame_global'] for e in g['prepare']['externals']):
        raise SystemExit(f'{name}: the prepare does not read the frame global')
    if not isinstance(g['margin_px'], int) or not 0 < g['margin_px'] <= 2048:
        raise SystemExit(f'{name}.margin_px must be 1 to 2048')


# Scripted trigger cache (backlog C7): the scripted trigger evaluation, hooked inside the AI weight cache's
# window; tools/scripted_trigger_cache.py proves it.
def check_scripted_trigger(build, t, mask):
    name = f'{build}.scripted_trigger_cache'
    if mask & FEATURES['ai_weight_cache'] == 0:
        raise SystemExit(f'{name}: needs ai_weight_cache qualified (the country AI update window and the scope key)')
    check_routine(name + '.evaluate', t['evaluate'])
    for key in ('vtable', 'resolve', 'instance_offset', 'bad_variant_access'):
        hexnum(t[key], f'{name}.{key}')


def scripted_trigger_literal(manifest, mask):
    if not mask & FEATURES['scripted_trigger_cache']:
        return '{}'
    r = manifest['scripted_trigger_cache']['evaluate']
    return f'{{{{{r["rva"]},{r["size"]},"{r["sha256"]}"}}}}'


# AI decisions weekly: the interior minister's decision planner, the country getter it calls first and its one call
# site; tools/ai_decisions_weekly.py proves them. The getter reads the weekly AI layout's registry.
def check_ai_decisions(build, d, mask):
    name = f'{build}.ai_decisions_weekly'
    if not mask & FEATURES['weekly_ai']:
        raise SystemExit(f'{name}: needs weekly_ai qualified (the country registry and the planning rhythm)')
    for key in ('planner', 'country_of', 'caller', 'country_self'):
        check_routine(f'{name}.{key}', d[key])
    site, caller = hexnum(d['call_site'], f'{name}.call_site'), d['caller']
    if not hexnum(caller['rva'], f'{name}.caller.rva') <= site < hexnum(caller['rva'], f'{name}.caller.rva') + caller['size'] - 4:
        raise SystemExit(f'{name}: the call site lies outside its caller')
    for key in ('scorer', 'minister_ai_offset', 'ai_core_slot', 'placeholder_global', 'country_slot'):
        hexnum(d[key], f'{name}.{key}')


def ai_decisions_literal(manifest, mask):
    if not mask & FEATURES['ai_decisions_weekly']:
        return '{}'
    d = manifest['ai_decisions_weekly']
    routine = lambda r: f'{{{r["rva"]},{r["size"]},"{r["sha256"]}"}}'
    return f'{{{routine(d["planner"])},{routine(d["country_of"])},{d["call_site"]}}}'


# Engine task threads: the job system's start-up spawn, the routine that publishes its pool, the group resize, the
# pool global, the normal group's code and its count's offset and slots; tools/engine_task_threads.py proves them.
def check_engine_task_threads(build, d):
    name = f'{build}.engine_task_threads'
    for key in ('spawn', 'publish', 'resize'):
        check_routine(f'{name}.{key}', d[key])
    spawn, publish = d['spawn'], d['publish']
    if d.get('publish_inlined') == 'spawn':
        spawn_start, publish_start = hexnum(spawn['rva'], f'{name}.spawn'), hexnum(publish['rva'], f'{name}.publish')
        if not spawn_start < publish_start <= publish_start + publish['size'] <= spawn_start + spawn['size']:
            raise SystemExit(f'{name}: the inlined publish span does not lie inside the spawn routine')
        if hexnum(d['publish_site'], f'{name}.publish_site') != publish_start:
            raise SystemExit(f'{name}: an inlined publish starts at its publish site')
    elif not any(e['kind'] == 'call' and e['target'] == publish['rva'] for e in spawn['externals']):
        raise SystemExit(f'{name}: the spawn routine does not call the publish routine')
    pool = hexnum(d['pool_global'], f'{name}.pool_global')
    if not any(e['kind'] == 'rip' and hexnum(e['target'], f'{name}.publish external') == pool for e in publish['externals']):
        raise SystemExit(f'{name}: the publish routine does not write the pool global')
    if d['normal_group'] != 1:
        raise SystemExit(f'{name}: the normal group code must be 1')
    count, slots = hexnum(d['count_offset'], f'{name}.count_offset'), hexnum(d['slots_offset'], f'{name}.slots_offset')
    if not isinstance(d['capacity'], int) or d['capacity'] < 2 or slots + 8 * d['capacity'] != count:
        raise SystemExit(f'{name}: the normal group slots must end at its count')
    for key in ('add', 'shrink', 'create', 'console', 'startup_site', 'publish_site', 'above_count_offset',
                'below_count_offset'):
        hexnum(d[key], f'{name}.{key}')


def engine_task_threads_literal(manifest, mask):
    if not mask & FEATURES['engine_task_threads']:
        return '{}'
    d = manifest['engine_task_threads']
    routine = lambda r: f'{{{r["rva"]},{r["size"]},"{r["sha256"]}"}}'
    return (f'{{{routine(d["spawn"])},{routine(d["publish"])},{routine(d["resize"])},{d["pool_global"]},'
            f'{d["normal_group"]},{d["count_offset"]},{d["capacity"]}}}')


# Megastructure placement scores (src/mega_scores.hpp); tools/mega_scores.py proves every value.
MEGA_ROUTINES = ('search', 'score_system', 'is_possible', 'can_queue', 'ai_weight')
MEGA_POINTS = ('fork_resume', 'possible_call', 'queue_call', 'weight_call')


def check_mega_scores(build, s):
    name = f'{build}.mega_scores'
    for key in MEGA_ROUTINES:
        check_routine(f'{name}.{key}', s[key])
    for key in MEGA_POINTS + ('profiler_flag_global',):
        hexnum(s[key], f'{name}.{key}')
    start, size = int(s['search']['rva'], 16), s['search']['size']
    site, original = hexnum(s['fork']['site'], f'{name}.fork.site'), bytes.fromhex(s['fork']['original'])
    if s['fork']['length'] != len(original) or not 5 <= len(original) <= 16 or \
            not start <= site <= start + size - len(original):
        raise SystemExit(f'{name}.fork: 5 to 16 reviewed bytes inside the search')
    score, score_size = int(s['score_system']['rva'], 16), s['score_system']['size']
    for key in ('possible_call', 'queue_call', 'weight_call'):
        if not score <= int(s[key], 16) <= score + score_size - 5:
            raise SystemExit(f'{name}.{key}: a call inside the scoring routine')


def mega_scores_literal(manifest, mask):
    if not mask & FEATURES['mega_scores']:
        return '{}'
    s = manifest['mega_scores']
    routine = lambda r: f'{{{r["rva"]},{r["size"]},"{r["sha256"]}"}}'
    original = bytes.fromhex(s['fork']['original'])
    fork = ('{' + routine(s['search']) + f',{s["fork"]["site"]},{len(original)},{{' +
            ','.join(f'0x{b:02x}' for b in original) + '}}')
    return ('{' + ','.join([routine(s[k]) for k in MEGA_ROUTINES] + [fork] + [s[k] for k in MEGA_POINTS] +
                           [s['profiler_flag_global']]) + '}')


# Component weights (src/component_weights.hpp); tools/component_weights.py proves every value.
COMPONENT_RUNS = ('fork', 'serve', 'check')
COMPONENT_POINTS = ('fork_resume', 'weight_call', 'after_call', 'check_next', 'check_skip')


def check_component_weights(build, s):
    name = f'{build}.component_weights'
    for key in ('best', 'weight'):
        check_routine(f'{name}.{key}', s[key])
    hexnum(s['parallel_for']['rva'], f'{name}.parallel_for.rva')
    if not isinstance(s['parallel_for']['size'], int) or not re.fullmatch(r'[0-9a-f]{64}', s['parallel_for']['sha256']):
        raise SystemExit(f'{name}.parallel_for: a size and a sha256')
    for key in COMPONENT_POINTS + ('profiler_flag_global',):
        hexnum(s[key], f'{name}.{key}')
    start, size = int(s['best']['rva'], 16), s['best']['size']
    for key in COMPONENT_RUNS:
        site, original = hexnum(s[key]['site'], f'{name}.{key}.site'), bytes.fromhex(s[key]['original'])
        if s[key]['length'] != len(original) or not 5 <= len(original) <= 16 or \
                not start <= site <= start + size - len(original):
            raise SystemExit(f'{name}.{key}: 5 to 16 reviewed bytes inside the search')


def component_weights_literal(manifest, mask):
    if not mask & FEATURES['component_weights']:
        return '{}'
    s = manifest['component_weights']
    routine = lambda r: f'{{{r["rva"]},{r["size"]},"{r["sha256"]}"}}'

    def run(key):
        original = bytes.fromhex(s[key]['original'])
        return ('{' + routine(s['best']) + f',{s[key]["site"]},{len(original)},{{' +
                ','.join(f'0x{b:02x}' for b in original) + '}}')
    return ('{' + ','.join([routine(s['best']), routine(s['weight']), routine(s['parallel_for'])] +
                           [run(k) for k in COMPONENT_RUNS] + [s[k] for k in COMPONENT_POINTS] +
                           [s['profiler_flag_global']]) + '}')


# Pass grain: the range split and the task wait (hooked), and the split's call sites proven to size their tasks by the
# thread count; tools/pass_grain.py proves them.
def check_pass_grain(build, d):
    name = f'{build}.pass_grain'
    for key in ('split', 'wait'):
        check_routine(f'{name}.{key}', d[key])
    pool = hexnum(d['pool_global'], f'{name}.pool_global')
    if [(e['kind'], hexnum(e['target'], f'{name}.split external')) for e in d['split']['externals']] != [('rip', pool)]:
        raise SystemExit(f'{name}: the split reads anything but the pool global')
    if [e['kind'] for e in d['wait']['externals']] != ['call']:
        raise SystemExit(f'{name}: the wait calls anything but its one thunk')
    allowed = [s for s in d['sites'] if s['takes'] != 'unknown']
    if len(allowed) != d['allowed'] or not 0 < len(allowed) <= 128:
        raise SystemExit(f'{name}: {len(allowed)} allowed sites (the section says {d["allowed"]}; at most 128)')
    for s in d['sites']:
        hexnum(s['site'], f'{name}.site')
        hexnum(s['routine'], f'{name}.routine')


def pass_grain_literal(ident, manifest, mask, lines):
    if not mask & FEATURES['pass_grain']:
        return '{}'
    d = manifest['pass_grain']
    routine = lambda r: f'{{{r["rva"]},{r["size"]},"{r["sha256"]}"}}'
    sites = [s['site'] for s in d['sites'] if s['takes'] != 'unknown']
    lines.append(f'inline constexpr std::uint32_t {ident}_pass_grain_sites[]={{{",".join(sites)}}};')
    return f'{{{routine(d["split"])},{routine(d["wait"])},{ident}_pass_grain_sites,{len(sites)}}}'


# Save sections (src/save_split.hpp): the gamestate writer and its section runs, for the save split and
# the write watch's `save` choice; tools/save_sections.py proves them. Present when either feature is qualified.
SAVE_SECTION_FEATURES = ('save_split', 'country_write_watch')
SAVE_SECTION_OPS = 2


def check_save_sections(build, s, mask):
    name = f'{build}.save_sections'
    if not mask & FEATURES['save_fast_writer']:
        raise SystemExit(f'{name}: needs save_fast_writer qualified (the memory file, blob and writer layout)')
    check_routine(name + '.writer', s['writer'])
    start, end = int(s['writer']['rva'], 16), int(s['writer']['rva'], 16) + s['writer']['size']
    seen = set()
    for section in s['sections']:
        at, original = hexnum(section['site'], f'{name}.site'), bytes.fromhex(section['original'])
        if not 5 <= section['length'] == len(original) <= 16 or not start <= at < at + len(original) <= end:
            raise SystemExit(f'{name}.{section["site"]}: a run of 5 to 16 bytes inside the writer')
        if original[:3] != bytes.fromhex('488bd7') or original[-3:] != bytes.fromhex('ff5008'):
            raise SystemExit(f'{name}.{section["site"]}: a run is `mov rdx, rdi` ... `call [rax+8]`')
        if not 1 <= len(section['ops']) <= SAVE_SECTION_OPS or any(o['kind'] not in (1, 2, 3) or not 0 <= o['target'] < 16 or
                                                                not 0 <= o['source'] < 16 for o in section['ops']):
            raise SystemExit(f'{name}.{section["site"]}: one or two register moves')
        if not isinstance(section['parallel'], bool) or not re.fullmatch(r'[a-z_]+', section['key'] or ''):
            raise SystemExit(f'{name}.{section["site"]}: a key and a parallel flag')
        if at in seen:
            raise SystemExit(f'{name}: duplicate site {section["site"]}')
        seen.add(at)
    for key in ('writer_clone_size', 'file_clone_size', 'blob_clone_size'):
        hexnum(s[key], f'{name}.{key}')


def save_sections_literal(ident, manifest, mask, lines):
    if not mask & sum(FEATURES[f] for f in SAVE_SECTION_FEATURES) or 'save_sections' not in manifest:
        return '{}'
    s = manifest['save_sections']
    lines.append(f'inline constexpr SaveSection {ident}_save_sections[]={{')
    for x in s['sections']:
        ops = ','.join(f'{{{o["kind"]},{o["target"]},{o["source"]},{o["displacement"]}}}' for o in x['ops'])
        lines.append(f'    {{"{x["key"]}",{x["site"]},{x["length"]},{{' + ','.join(f'0x{b:02x}' for b in bytes.fromhex(x['original'])) +
                     f'}},{{{ops}}},{"true" if x["parallel"] else "false"}}},')
    lines.append('};')
    w = s['writer']
    return (f'{{{{{w["rva"]},{w["size"]},"{w["sha256"]}"}},{ident}_save_sections,{len(s["sections"])},'
            f'{s["writer_clone_size"]},{s["file_clone_size"]},{s["blob_clone_size"]}}}')


# The game epoch (src/game_epoch.hpp): two routines the DLL detours whenever the build offers them, so
# every day- or id-keyed cache can tell one game state from the next. tools/game_epoch.py proves them. Present only
# with weekly_ai qualified (every cache that listens reads the date through its layout).
def check_game_epoch(build, g, mask):
    name = f'{build}.game_epoch'
    if not mask & FEATURES['weekly_ai']:
        raise SystemExit(f'{name}: needs weekly_ai qualified (the game date and the game state global)')
    for key in ('load_key', 'new_game'):
        check_routine(f'{name}.{key}', g[key])


# The spam guard (src/spam_guard.hpp): each guarded operation's routines and reviewed sites. The ethics repair: the
# routine holding its call site, the repair and the recount it calls once per pass (each hash-checked whole), each site's
# direct call and its return address, the cap define, the container and field offsets, and the pass limit. Its scope key
# is the country id the weekly AI layout reads and its day is the weekly AI's game date, so it needs weekly_ai
# qualified. tools/spam_guard.py proves every value.
SPAM_ETHICS_SITES = ('entry_site', 'entry_resume', 'pass_site', 'pass_resume', 'cap_rva')
SPAM_ETHICS_OFFSETS = ('container_offset', 'list_offset', 'count_offset', 'cost_offset', 'country_id_offset')


def check_spam_guard(build, g, mask):
    name = f'{build}.spam_guard'
    if not mask & FEATURES['weekly_ai']:
        raise SystemExit(f'{name}: needs weekly_ai qualified (the game day and the country id)')
    e = g['ethics_repair']
    for key in ('caller', 'entry', 'pass_routine'):
        check_routine(f'{name}.ethics_repair.{key}', e[key])
    entry, recount, caller = (hexnum(e[k]['rva'], k) for k in ('entry', 'pass_routine', 'caller'))
    site, resume, pass_site, pass_resume = (hexnum(e[k], f'{name}.{k}') for k in SPAM_ETHICS_SITES[:4])
    if resume != site + 5 or pass_resume != pass_site + 5:
        raise SystemExit(f'{name}: each return address is its 5-byte call site + 5')
    if not caller <= site < caller + e['caller']['size'] or not entry <= pass_site < entry + e['entry']['size']:
        raise SystemExit(f'{name}: the entry site lies in the caller and the pass site in the entry')
    if not any(x['kind'] == 'call' and hexnum(x['target'], 'call') == entry for x in e['caller']['externals']):
        raise SystemExit(f'{name}: the caller does not call the repair')
    calls = [x for x in e['entry']['externals'] if x['kind'] == 'call' and hexnum(x['target'], 'call') == recount]
    if len(calls) != 1 or entry + hexnum(calls[0]['offset'], 'offset') != pass_site:
        raise SystemExit(f'{name}: the repair calls the recount once, at the pass site')
    if not hexnum(e['cap_rva'], 'cap_rva') or any(not hexnum(e[k], k) for k in ('container_offset', 'count_offset', 'cost_offset',
                                                                              'country_id_offset')):
        raise SystemExit(f'{name}: the cap and the offsets must not be zero')
    if not isinstance(e['pass_limit'], int) or not 1 <= e['pass_limit'] <= 1000000:
        raise SystemExit(f'{name}.pass_limit must be 1 to 1,000,000')


# The script watch (src/script_watch.hpp): the event trigger and event run routines, and the event id string's
# offset from each one's `this`; tools/script_watch.py proves every value.
def check_script_watch(build, w):
    name = f'{build}.script_watch'
    check_routine(name + '.event_trigger', w['event_trigger'])
    check_routine(name + '.event_run', w['event_run'])
    if w['trigger_name_offset'] != '0x20' or w['run_name_offset'] != '-0x58':
        raise SystemExit(f'{name}: the name offsets the DLL reads are +0x20 and -0x58; review tools/script_watch.py')
    if w.get('scripted_trigger_name_offset') != '0x50' or w.get('on_action_name_offset') != '0x20':
        raise SystemExit(f'{name}: the sampled names the DLL reads are a call site +0x50 and an on_action +0x20; '
                         'review tools/script_watch.py')


def script_watch_literal(manifest, mask):
    if not mask & FEATURES['script_watch']:
        return '{}'
    w = manifest['script_watch']
    routine = lambda x: f'{{{x["rva"]},{x["size"]},"{x["sha256"]}"}}'
    return ('{' + routine(w['event_trigger']) + ',' + routine(w['event_run']) +
            f',{int(w["trigger_name_offset"], 16)},-{int(w["run_name_offset"][1:], 16)}' +
            f',{int(w["scripted_trigger_name_offset"], 16)},{int(w["on_action_name_offset"], 16)}' + '}')


# The fleet ceiling (src/fleet_ceiling.hpp); tools/fleet_ceiling.py proves every value.
FLEET_CEILING_ROUTINES = ('execute', 'used_naval_proof', 'max_capacity', 'ship_queue_hook', 'naval_stat',
                          'queue_add_routine', 'item_payment')
FLEET_CEILING_ITEM_SIZES = ('item_id_in_item', 'item_buildable_offset', 'item_country_offset')
FLEET_CEILING_SIZES = ('buildable_offset', 'type_slot', 'country_id_offset', 'country_id_in_country', 'used_naval_offset',
                       'embedded_offset', 'design_slot', 'stage_index_offset', 'stages_offset', 'stage_count_offset',
                       'stage_stride', 'stage_size_offset', 'size_usage_offset', 'registry_count_offset',
                       'registry_entries_offset', 'registry_entry_stride', 'registry_entry_object')
FLEET_CEILING_TOKENS = ('buildable_ship', 'buildable_federation_ship', 'buildable_ship_reinforcement',
                        'buildable_federation_ship_reinforcement', 'buildable_galactic_community_ship',
                        'buildable_galactic_community_ship_reinforcement', 'buildable_colony_ship')


def check_fleet_ceiling(build, f, mask):
    name = f'{build}.fleet_ceiling'
    if not mask & FEATURES['weekly_ai']:
        raise SystemExit(f'{name}: needs weekly_ai qualified (the game day)')
    for key in FLEET_CEILING_ROUTINES:
        r = f[key]
        if not hexnum(r['rva'], f'{name}.{key}') or not isinstance(r['size'], int) or r['size'] <= 0 or                 not re.fullmatch(r'[0-9a-f]{64}', r['sha256']):
            raise SystemExit(f'{name}.{key}: rva, size and sha256 required')
    if set(f['tokens']) != set(FLEET_CEILING_TOKENS) or len({f['tokens'][k] for k in FLEET_CEILING_TOKENS}) != 7:
        raise SystemExit(f'{name}: seven distinct buildable type tokens expected')
    for key in FLEET_CEILING_SIZES:
        value = f[key] if isinstance(f[key], int) else hexnum(f[key], f'{name}.{key}')
        if not 0 <= value < 0x10000:
            raise SystemExit(f'{name}.{key}: an implausible offset')
    if f['fixed_point_one'] != 100000 or f['type_slot'] != '0x80' or f['stage_stride'] != '0x110':
        raise SystemExit(f'{name}: the reviewed layout changed; review tools/fleet_ceiling.py')


def fleet_ceiling_literal(manifest, mask):
    if not mask & FEATURES['fleet_ceiling']:
        return '{}'
    f = manifest['fleet_ceiling']
    routine = lambda r: f'{{{r["rva"]},{r["size"]},"{r["sha256"]}"}}'
    sizes = ','.join(str(f[k]) if isinstance(f[k], int) else f[k] for k in FLEET_CEILING_SIZES)
    tokens = ','.join(f['tokens'][k] for k in FLEET_CEILING_TOKENS)
    items = ','.join(f[k] for k in FLEET_CEILING_ITEM_SIZES)
    return ('{' + ','.join(routine(f[k]) for k in FLEET_CEILING_ROUTINES[:5]) + f',{f["country_registry_rva"]},'
            f'{f["fallback_country_rva"]},' + sizes + ',{' + tokens + f'}},{f["fixed_point_one"]},' +
            ','.join(routine(f[k]) for k in FLEET_CEILING_ROUTINES[5:]) + f',{f["item_registry_rva"]},' + items +
            f',{f["null_buildable_rva"]}' + '}')


# Fleet hibernation (src/fleet_hibernate.hpp); tools/fleet_hibernate.py proves every value.
FLEET_HIBERNATE_ROUTINES = ('update', 'serial_update', 'repair')


def check_fleet_hibernate(build, h, mask):
    name = f'{build}.fleet_hibernate'
    if not mask & FEATURES['weekly_ai']:
        raise SystemExit(f'{name}: needs weekly_ai qualified (its cadence predicate)')
    if not mask & (FEATURES['ship_exp_idle'] | FEATURES['ai_ship_regen_weekly']):
        raise SystemExit(f'{name}: needs the ship daily layout qualified (its ship and fleet lookups)')
    for key in FLEET_HIBERNATE_ROUTINES:
        r = h[key]
        if not hexnum(r['rva'], f'{name}.{key}') or not isinstance(r['size'], int) or r['size'] <= 0 or \
                not re.fullmatch(r'[0-9a-f]{64}', r['sha256']):
            raise SystemExit(f'{name}.{key}: rva, size and sha256 required')
    repair_return = hexnum(h['repair_return'], f'{name}.repair_return')
    serial = int(h['serial_update']['rva'], 16)
    if not serial < repair_return <= serial + h['serial_update']['size']:
        raise SystemExit(f'{name}.repair_return: outside the serial update')
    if not 0 < hexnum(h['fleet_flags'], f'{name}.fleet_flags') < 0x10000 or not 0 <= h['fleet_moving_bit'] < 32:
        raise SystemExit(f'{name}: an implausible fleet flag word or bit')


def fleet_hibernate_literal(manifest, mask):
    if not mask & FEATURES['fleet_hibernate']:
        return '{}'
    h = manifest['fleet_hibernate']
    routine = lambda r: f'{{{r["rva"]},{r["size"]},"{r["sha256"]}"}}'
    return ('{' + ','.join(routine(h[k]) for k in FLEET_HIBERNATE_ROUTINES) +
            f',{h["repair_return"]},{h["fleet_flags"]},{h["fleet_moving_bit"]}}}')


# The map end guard (src/map_end_guard.hpp): the merge task and the record layout it walks; tools/map_end_guard.py
# proves every value, and the DLL checks the same layout.
MAP_END_LAYOUT = {'context': '0x30', 'head': '0x40', 'chain': '0x580', 'stride': 40, 'slots': '0x8', 'mask': '0x14',
                  'extra': '0x18'}


def check_map_end_guard(build, g):
    name = f'{build}.map_end_guard'
    check_routine(name + '.merge_task', g['merge_task'])
    if g['layout'] != MAP_END_LAYOUT:
        raise SystemExit(f'{name}: the layout the DLL reads is {MAP_END_LAYOUT}; review tools/map_end_guard.py')


# The resource table memo (src/resource_table_memo.hpp); tools/resource_table_memo.py proves every value.
RESOURCE_MEMO_ROUTINES = ('upkeep_pass', 'second_pass', 'upkeep_step', 'second_step', 'upkeep_rule_pass',
                          'upkeep_parent_pass', 'upkeep_add_pass', 'second_rule_pass', 'second_parent_pass',
                          'second_add_pass', 'apply', 'category_lookup', 'rule_lookup', 'rule_id_lookup',
                          'modifier_lookup', 'record_value', 'record_add', 'record_parent')
RESOURCE_MEMO_PLACES = ('upkeep_return', 'second_return', 'resource_db', 'modifier_definitions', 'clamp',
                        'all_categories', 'profiler_flag')
RESOURCE_MEMO_LAYOUT = ('category_parent', 'rule_lists', 'rule_list_stride', 'rule_list_count', 'upkeep_kind',
                        'second_kind', 'rule_stride', 'rule_ids', 'rule_id', 'rule_trigger', 'list_ids', 'list_count',
                        'list_values', 'list_value_stride', 'vector_count', 'resource_db_list', 'resource_index',
                        'valid_slot', 'no_modifier', 'category_name')


def check_resource_table_memo(build, r):
    name = f'{build}.resource_table_memo'
    for k in RESOURCE_MEMO_ROUTINES:
        routine = r[k]
        hexnum(routine['rva'], f'{name}.{k}.rva')
        if not isinstance(routine['size'], int) or routine['size'] <= 0 or not re.fullmatch(r'[0-9a-f]{64}', routine['sha256']):
            raise SystemExit(f'{name}.{k}: a positive size and a sha256 are required')
    for k in RESOURCE_MEMO_PLACES:
        hexnum(r[k], f'{name}.{k}')
    for k in RESOURCE_MEMO_LAYOUT:
        hexnum(r['layout'][k], f'{name}.layout.{k}')
    if set(r['layout']) != set(RESOURCE_MEMO_LAYOUT):
        raise SystemExit(f'{name}.layout: the reviewed fields changed; review tools/resource_table_memo.py')


# Strike craft speed (src/strike_craft_speed.hpp); tools/strike_craft_speed.py proves every value.
STRIKE_RUNS = (('prepare', 'manager'), ('end', 'manager'), ('serve', 'update'), ('check', 'update'), ('hit', 'update'))
STRIKE_POINTS = ('loop', 'exit', 'end_resume', 'serve_resume', 'served', 'hit_clear', 'hit_set')
STRIKE_GLOBALS = ('craft_table_global', 'null_craft_global', 'ship_table_global', 'null_ship_global', 'modifier_defs_global',
                  'hit_flag_global')


def check_strike_craft_speed(build, s):
    name = f'{build}.strike_craft_speed'
    for key in ('update', 'manager'):
        check_routine(f'{name}.{key}', s[key])
    for key in STRIKE_POINTS + STRIKE_GLOBALS:
        hexnum(s[key], f'{name}.{key}')
    for key, owner in STRIKE_RUNS:
        start = int(s[owner]['rva'], 16)
        site, original = hexnum(s[key]['site'], f'{name}.{key}.site'), bytes.fromhex(s[key]['original'])
        if s[key]['length'] != len(original) or not 5 <= len(original) <= 16 or \
                not start <= site <= start + s[owner]['size'] - len(original):
            raise SystemExit(f'{name}.{key}: 5 to 16 reviewed bytes inside the {owner}')


# Ship step skip (src/ship_step_skip.hpp); tools/ship_step_skip.py proves every value.
SHIP_STEP_RUNS = ('prepare', 'serve')
SHIP_STEP_POINTS = ('loop', 'step_call', 'after_step')
SHIP_STEP_GLOBALS = ('ship_count_global', 'ship_list_global', 'fleet_table_global', 'null_fleet_global')


def check_ship_step_skip(build, s):
    name = f'{build}.ship_step_skip'
    for key in ('micro', 'step'):
        check_routine(f'{name}.{key}', s[key])
    for key in SHIP_STEP_POINTS + SHIP_STEP_GLOBALS:
        hexnum(s[key], f'{name}.{key}')
    start = int(s['micro']['rva'], 16)
    for key in SHIP_STEP_RUNS:
        site, original = hexnum(s[key]['site'], f'{name}.{key}.site'), bytes.fromhex(s[key]['original'])
        if s[key]['length'] != len(original) or not 5 <= len(original) <= 16 or \
                not start <= site <= start + s['micro']['size'] - len(original):
            raise SystemExit(f'{name}.{key}: 5 to 16 reviewed bytes inside the micro update')


def ship_step_skip_literal(manifest, mask):
    if not mask & FEATURES['ship_step_skip']:
        return '{}'
    s = manifest['ship_step_skip']
    routine = lambda r: f'{{{r["rva"]},{r["size"]},"{r["sha256"]}"}}'

    def run(key):
        original = bytes.fromhex(s[key]['original'])
        return ('{' + routine(s['micro']) + f',{s[key]["site"]},{len(original)},{{' +
                ','.join(f'0x{b:02x}' for b in original) + '}}')
    return ('{' + ','.join([routine(s['micro']), routine(s['step'])] + [run(k) for k in SHIP_STEP_RUNS] +
                           [s[k] for k in SHIP_STEP_POINTS + SHIP_STEP_GLOBALS]) + '}')


# Tech scan (src/tech_scan.hpp); tools/tech_scan.py proves every value.
TECH_SCAN_RUNS = ('fork', 'serve', 'check')
TECH_SCAN_POINTS = ('fork_resume', 'call', 'passed', 'skipped', 'daily_return')


def check_tech_scan(build, s):
    name = f'{build}.tech_scan'
    for key in ('scan', 'can_research'):
        check_routine(f'{name}.{key}', s[key])
    for key in TECH_SCAN_POINTS + ('profiler_flag_global',):
        hexnum(s[key], f'{name}.{key}')
    start, size = int(s['scan']['rva'], 16), s['scan']['size']
    for key in TECH_SCAN_RUNS:
        site, original = hexnum(s[key]['site'], f'{name}.{key}.site'), bytes.fromhex(s[key]['original'])
        if s[key]['length'] != len(original) or not 5 <= len(original) <= 16 or \
                not start <= site <= start + size - len(original):
            raise SystemExit(f'{name}.{key}: 5 to 16 reviewed bytes inside the scan')


def tech_scan_literal(manifest, mask):
    if not mask & FEATURES['tech_scan']:
        return '{}'
    s = manifest['tech_scan']
    routine = lambda r: f'{{{r["rva"]},{r["size"]},"{r["sha256"]}"}}'

    def run(key):
        original = bytes.fromhex(s[key]['original'])
        return ('{' + routine(s['scan']) + f',{s[key]["site"]},{len(original)},{{' +
                ','.join(f'0x{b:02x}' for b in original) + '}}')
    return ('{' + ','.join([routine(s['scan']), routine(s['can_research'])] + [run(k) for k in TECH_SCAN_RUNS] +
                           [s[k] for k in TECH_SCAN_POINTS] + [s['profiler_flag_global']]) + '}')


# Aura apply skip (src/aura_apply_skip.hpp); tools/aura_apply_skip.py proves every value.
AURA_RUNS = ('prepare', 'serve')
AURA_POINTS = ('loop', 'apply_call', 'after_apply')
AURA_GLOBALS = ('list_count_global', 'list_global', 'result_table_global')
AURA_ROUTINES = ('dispatcher', 'apply', 'hash', 'inner')


def check_aura_apply_skip(build, s):
    name = f'{build}.aura_apply_skip'
    for key in AURA_ROUTINES:
        check_routine(f'{name}.{key}', s[key])
    for key in AURA_POINTS + AURA_GLOBALS:
        hexnum(s[key], f'{name}.{key}')
    start = int(s['dispatcher']['rva'], 16)
    for key in AURA_RUNS:
        site, original = hexnum(s[key]['site'], f'{name}.{key}.site'), bytes.fromhex(s[key]['original'])
        if s[key]['length'] != len(original) or not 5 <= len(original) <= 16 or \
                not start <= site <= start + s['dispatcher']['size'] - len(original):
            raise SystemExit(f'{name}.{key}: 5 to 16 reviewed bytes inside the dispatcher')


def aura_apply_skip_literal(manifest, mask):
    if not mask & FEATURES['aura_apply_skip']:
        return '{}'
    s = manifest['aura_apply_skip']
    routine = lambda r: f'{{{r["rva"]},{r["size"]},"{r["sha256"]}"}}'

    def run(key):
        original = bytes.fromhex(s[key]['original'])
        return ('{' + routine(s['dispatcher']) + f',{s[key]["site"]},{len(original)},{{' +
                ','.join(f'0x{b:02x}' for b in original) + '}}')
    return ('{' + ','.join([routine(s[k]) for k in AURA_ROUTINES] + [run(k) for k in AURA_RUNS] +
                           [s[k] for k in AURA_POINTS + AURA_GLOBALS]) + '}')


def strike_craft_speed_literal(manifest, mask):
    if not mask & FEATURES['strike_craft_speed']:
        return '{}'
    s = manifest['strike_craft_speed']
    routine = lambda r: f'{{{r["rva"]},{r["size"]},"{r["sha256"]}"}}'

    def run(key, owner):
        original = bytes.fromhex(s[key]['original'])
        return ('{' + routine(s[owner]) + f',{s[key]["site"]},{len(original)},{{' +
                ','.join(f'0x{b:02x}' for b in original) + '}}')
    return ('{' + ','.join([routine(s['update']), routine(s['manager'])] + [run(k, o) for k, o in STRIKE_RUNS] +
                           [s[k] for k in STRIKE_POINTS + STRIKE_GLOBALS]) + '}')


# Hangar refill (src/ship_step_skip.hpp); tools/hangar_refill.py proves every value.
def check_hangar_refill(build, s):
    name = f'{build}.hangar_refill'
    for key in ('update', 'capacity'):
        check_routine(f'{name}.{key}', s[key])
    hexnum(s['hangar_call'], f'{name}.hangar_call')


def hangar_refill_literal(manifest, mask):
    if not mask & FEATURES['hangar_refill']:
        return '{}'
    s = manifest['hangar_refill']
    routine = lambda r: f'{{{r["rva"]},{r["size"]},"{r["sha256"]}"}}'
    return '{' + ','.join([routine(s['update']), routine(s['capacity']), s['hangar_call']]) + '}'


# Strike craft skip (src/strike_craft_speed.hpp); tools/strike_craft_skip.py proves every value.
STRIKE_SKIP_ROUTINES = ('manager', 'lookup', 'distance')
STRIKE_SKIP_POINTS = ('head_resume', 'next_craft', 'null_target_global')


def check_strike_craft_skip(build, s, speed):
    name = f'{build}.strike_craft_skip'
    for key in STRIKE_SKIP_ROUTINES:
        check_routine(f'{name}.{key}', s[key])
    for key in STRIKE_SKIP_POINTS:
        hexnum(s[key], f'{name}.{key}')
    if s['manager'] != speed['manager']:
        raise SystemExit(f'{name}.manager: not the strike craft speed\'s manager')
    start = int(s['manager']['rva'], 16)
    site, original = hexnum(s['head']['site'], f'{name}.head.site'), bytes.fromhex(s['head']['original'])
    if s['head']['length'] != len(original) or not 5 <= len(original) <= 16 or \
            not start <= site <= start + s['manager']['size'] - len(original):
        raise SystemExit(f'{name}.head: 5 to 16 reviewed bytes inside the manager')


def strike_craft_skip_literal(manifest, mask):
    if not mask & FEATURES['strike_craft_skip']:
        return '{}'
    s = manifest['strike_craft_skip']
    routine = lambda r: f'{{{r["rva"]},{r["size"]},"{r["sha256"]}"}}'
    original = bytes.fromhex(s['head']['original'])
    head = ('{' + routine(s['manager']) + f',{s["head"]["site"]},{len(original)},{{' +
            ','.join(f'0x{b:02x}' for b in original) + '}}')
    return '{' + ','.join([routine(s[k]) for k in STRIKE_SKIP_ROUTINES] + [head] + [s[k] for k in STRIKE_SKIP_POINTS]) + '}'


# Combat map lean (src/combat_map_lean.hpp); tools/combat_map_lean.py proves every value.
COMBAT_MAP_LEAN_POINTS = ('lookup_call', 'lookup_target', 'missile_call', 'missile_target', 'map_global')


def check_combat_map_lean(build, s):
    name = f'{build}.combat_map_lean'
    check_routine(f'{name}.micro', s['micro'])
    check_routine(f'{name}.lookup', s['lookup'])
    for key in COMBAT_MAP_LEAN_POINTS:
        hexnum(s[key], f'{name}.{key}')
    start = int(s['micro']['rva'], 16)
    for call in ('lookup_call', 'missile_call'):
        if not start <= int(s[call], 16) <= start + s['micro']['size'] - 5:
            raise SystemExit(f'{name}.{call}: a five-byte call inside the micro update')
    if s['lookup_target'] != s['lookup']['rva']:
        raise SystemExit(f'{name}.lookup_target: the reviewed lookup routine')


def combat_map_lean_literal(manifest, mask):
    if not mask & FEATURES['combat_map_lean']:
        return '{}'
    s = manifest['combat_map_lean']
    routines = [f'{{{s[r]["rva"]},{s[r]["size"]},"{s[r]["sha256"]}"}}' for r in ('micro', 'lookup')]
    return '{' + ','.join(routines + [s[k] for k in COMBAT_MAP_LEAN_POINTS]) + '}'


# Daily ship prefetch (src/daily_ship_prefetch.hpp); tools/daily_ship_prefetch.py proves every value.
DAILY_SHIP_PREFETCH_POINTS = ('ship_call', 'ship_target', 'ship_table_global')


def check_daily_ship_prefetch(build, s):
    name = f'{build}.daily_ship_prefetch'
    check_routine(f'{name}.day', s['day'])
    for key in DAILY_SHIP_PREFETCH_POINTS:
        hexnum(s[key], f'{name}.{key}')
    start = int(s['day']['rva'], 16)
    if not start <= int(s['ship_call'], 16) <= start + s['day']['size'] - 5:
        raise SystemExit(f'{name}.ship_call: a five-byte call inside the daily update')


def daily_ship_prefetch_literal(manifest, mask):
    if not mask & FEATURES['daily_ship_prefetch']:
        return '{}'
    s = manifest['daily_ship_prefetch']
    r = s['day']
    return '{' + ','.join([f'{{{r["rva"]},{r["size"]},"{r["sha256"]}"}}'] + [s[k] for k in DAILY_SHIP_PREFETCH_POINTS]) + '}'


# Strike craft prefetch (src/strike_craft_prefetch.hpp); tools/strike_craft_prefetch.py proves every value.
STRIKE_CRAFT_PREFETCH_POINTS = ('item_call', 'item_target', 'craft_table_global', 'ship_table_global')


def check_strike_craft_prefetch(build, s):
    name = f'{build}.strike_craft_prefetch'
    check_routine(f'{name}.span', s['span'])
    for key in STRIKE_CRAFT_PREFETCH_POINTS:
        hexnum(s[key], f'{name}.{key}')
    start = int(s['span']['rva'], 16)
    if not start <= int(s['item_call'], 16) <= start + s['span']['size'] - 5:
        raise SystemExit(f'{name}.item_call: a five-byte call inside the span')


def strike_craft_prefetch_literal(manifest, mask):
    if not mask & FEATURES['strike_craft_prefetch']:
        return '{}'
    s = manifest['strike_craft_prefetch']
    r = s['span']
    return '{' + ','.join([f'{{{r["rva"]},{r["size"]},"{r["sha256"]}"}}'] + [s[k] for k in STRIKE_CRAFT_PREFETCH_POINTS]) + '}'


# Micro prefetch (src/micro_prefetch.hpp); tools/micro_prefetch.py proves every value.
MICRO_PREFETCH_POINTS = ('engage_call', 'engage_target', 'alive_call', 'alive_target', 'fleet_list_global',
                         'fleet_table_global', 'ship_table_global')


def check_micro_prefetch(build, s):
    name = f'{build}.micro_prefetch'
    check_routine(f'{name}.micro', s['micro'])
    for key in MICRO_PREFETCH_POINTS:
        hexnum(s[key], f'{name}.{key}')
    start = int(s['micro']['rva'], 16)
    for call in ('engage_call', 'alive_call'):
        if not start <= int(s[call], 16) <= start + s['micro']['size'] - 5:
            raise SystemExit(f'{name}.{call}: a five-byte call inside the micro update')


def micro_prefetch_literal(manifest, mask):
    if not mask & FEATURES['micro_prefetch']:
        return '{}'
    s = manifest['micro_prefetch']
    r = s['micro']
    return '{' + ','.join([f'{{{r["rva"]},{r["size"]},"{r["sha256"]}"}}'] + [s[k] for k in MICRO_PREFETCH_POINTS]) + '}'


# Fleet prefetch (src/fleet_prefetch.hpp); tools/fleet_prefetch.py proves every value.
FLEET_PREFETCH_ROUTINES = ('micro', 'step', 'movement', 'apply')
FLEET_PREFETCH_POINTS = ('step_call', 'apply_call', 'fleet_list_global', 'fleet_table_global')


def check_fleet_prefetch(build, s):
    name = f'{build}.fleet_prefetch'
    for key in FLEET_PREFETCH_ROUTINES:
        check_routine(f'{name}.{key}', s[key])
    for key in FLEET_PREFETCH_POINTS:
        hexnum(s[key], f'{name}.{key}')
    for call, holder in (('step_call', 'micro'), ('apply_call', 'movement')):
        start, site = int(s[holder]['rva'], 16), int(s[call], 16)
        if not start <= site <= start + s[holder]['size'] - 5:
            raise SystemExit(f'{name}.{call}: a five-byte call inside the {holder}')


def fleet_prefetch_literal(manifest, mask):
    if not mask & FEATURES['fleet_prefetch']:
        return '{}'
    s = manifest['fleet_prefetch']
    routine = lambda r: f'{{{r["rva"]},{r["size"]},"{r["sha256"]}"}}'
    return '{' + ','.join([routine(s[k]) for k in FLEET_PREFETCH_ROUTINES] + [s[k] for k in FLEET_PREFETCH_POINTS]) + '}'


# Fixed sine (src/fixed_sine.hpp); tools/fixed_sine.py proves every value.
FIXED_SINE_OFFSET, FIXED_SINE_LENGTH = 0x1d, 435


def check_fixed_sine(build, s):
    name = f'{build}.fixed_sine'
    check_routine(f'{name}.series', s['series'])
    start, size = int(s['series']['rva'], 16), s['series']['size']
    if size != FIXED_SINE_OFFSET + FIXED_SINE_LENGTH or hexnum(s['site'], f'{name}.site') != start + FIXED_SINE_OFFSET or \
            s['length'] != FIXED_SINE_LENGTH:
        raise SystemExit(f'{name}: the body written is {FIXED_SINE_LENGTH} bytes from +{FIXED_SINE_OFFSET:#x} to the end')


def fixed_sine_literal(manifest, mask):
    if not mask & FEATURES['fixed_sine']:
        return '{}'
    r = manifest['fixed_sine']['series']
    return f'{{{{{r["rva"]},{r["size"]},"{r["sha256"]}"}}}}'


# Strike angle wrap (src/strike_angle_wrap.hpp); tools/strike_angle_wrap.py proves every value.
STRIKE_ANGLE_LENGTH = 70


def check_strike_angle_wrap(build, s):
    name = f'{build}.strike_angle_wrap'
    check_routine(f'{name}.body', s['body'])
    site, original, start = hexnum(s['site'], f'{name}.site'), bytes.fromhex(s['original']), int(s['body']['rva'], 16)
    if s['length'] != STRIKE_ANGLE_LENGTH or len(original) != STRIKE_ANGLE_LENGTH or \
            not start <= site <= start + s['body']['size'] - STRIKE_ANGLE_LENGTH:
        raise SystemExit(f'{name}: {STRIKE_ANGLE_LENGTH} reviewed bytes inside the body')


def strike_angle_wrap_literal(manifest, mask):
    if not mask & FEATURES['strike_angle_wrap']:
        return '{}'
    s = manifest['strike_angle_wrap']
    r = s['body']
    original = ','.join(f'0x{b:02x}' for b in bytes.fromhex(s['original']))
    return f'{{{{{r["rva"]},{r["size"]},"{r["sha256"]}"}},{s["site"]},{{{original}}}}}'


# Planet icon resources (src/planet_icon_resources.hpp); tools/planet_icon_resources.py proves every value.
PLANET_RUNS = (('fork', 'helper'), ('end', 'helper'), ('serve', 'resources'), ('check', 'resources'))
PLANET_POINTS = ('loop', 'exit', 'end_loop', 'call', 'after_call', 'check_resume')
PLANET_GLOBALS = ('entry_vtable', 'planet_table_global', 'viewer_global', 'viewer_getter', 'country_table_global',
                  'table_allocator_vtable')


def check_planet_icon_resources(build, s):
    name = f'{build}.planet_icon_resources'
    for key in ('helper', 'resources'):
        check_routine(f'{name}.{key}', s[key])
    for key in PLANET_POINTS + PLANET_GLOBALS:
        hexnum(s[key], f'{name}.{key}')
    # The viewing country's register, as a MidContext index: r14 on 4.6.0 and 4.6.1, r15 on 4.6.2.
    if s['viewer_register'] not in (14, 15) or isinstance(s['viewer_register'], bool):
        raise SystemExit(f'{name}.viewer_register: r14 or r15 (14 or 15), the reviewed shapes\' registers')
    for key, owner in PLANET_RUNS:
        start = int(s[owner]['rva'], 16)
        site, original = hexnum(s[key]['site'], f'{name}.{key}.site'), bytes.fromhex(s[key]['original'])
        if s[key]['length'] != len(original) or not 5 <= len(original) <= 16 or \
                not start <= site <= start + s[owner]['size'] - len(original):
            raise SystemExit(f'{name}.{key}: 5 to 16 reviewed bytes inside the {owner}')


def planet_icon_resources_literal(manifest, mask):
    if not mask & FEATURES['planet_icon_resources']:
        return '{}'
    s = manifest['planet_icon_resources']
    routine = lambda r: f'{{{r["rva"]},{r["size"]},"{r["sha256"]}"}}'

    def run(key, owner):
        original = bytes.fromhex(s[key]['original'])
        return ('{' + routine(s[owner]) + f',{s[key]["site"]},{len(original)},{{' +
                ','.join(f'0x{b:02x}' for b in original) + '}}')
    return ('{' + ','.join([routine(s['helper']), routine(s['resources'])] + [run(k, o) for k, o in PLANET_RUNS] +
                           [s[k] for k in PLANET_POINTS + PLANET_GLOBALS] + [str(s['viewer_register'])]) + '}')


def resource_table_memo_literal(manifest, mask):
    if not mask & FEATURES['resource_table_memo']:
        return '{}'
    r = manifest['resource_table_memo']
    routine = lambda x: f'{{{x["rva"]},{x["size"]},"{x["sha256"]}"}}'
    return ('{' + ','.join(routine(r[k]) for k in RESOURCE_MEMO_ROUTINES) + ',' +
            ','.join(r[k] for k in RESOURCE_MEMO_PLACES) + ',' +
            ','.join(r['layout'][k] for k in RESOURCE_MEMO_LAYOUT) + '}')


# The subsystem clock's phase map (research/Phase Clock.md): one engine routine per phase and every direct call of it,
# each caller hash-checked; tools/phase_map.py proves every value against the executable. Not a feature: the clock
# reads it on any build whose manifest has it.
def check_phase_routine(name, routine):
    hexnum(routine['rva'], f'{name}.rva')
    if not isinstance(routine['size'], int) or routine['size'] <= 0:
        raise SystemExit(f'{name}.size must be a positive integer')
    if not re.fullmatch(r'[0-9a-f]{64}', routine['sha256']):
        raise SystemExit(f'{name}.sha256 must be 64 lowercase hex characters')


def check_phase_map(build, section):
    names = set()
    for phase in section['phases']:
        name = f'{build}.phase_map.{phase["name"]}'
        if not re.fullmatch(r'[a-z_]+(/[a-z_]+)*', phase['name']) or phase['name'] in names:
            raise SystemExit(f'{name}: a phase name is a unique lowercase path')
        names.add(phase['name'])
        for text in (phase['subsystem'], phase['entry_owner']):
            if not isinstance(text, str) or '"' in text or chr(92) in text:
                raise SystemExit(f'{name}: subsystem and entry_owner are plain strings')
        if not phase['subsystem']:
            raise SystemExit(f'{name}: a subsystem is required')
        if not isinstance(phase['calls_per_day'], int) or phase['calls_per_day'] <= 0:
            raise SystemExit(f'{name}.calls_per_day must be a positive integer')
        check_phase_routine(name + '.routine', phase['routine'])
        last = -1
        for k, site in enumerate(phase['sites']):
            rva = hexnum(site['rva'], f'{name}.sites[{k}].rva')
            caller = site['caller']
            check_phase_routine(f'{name}.sites[{k}].caller', caller)
            begin = hexnum(caller['rva'], f'{name}.sites[{k}].caller.rva')
            if rva <= last or not begin <= rva <= begin + caller['size'] - 5:
                raise SystemExit(f'{name}: sites rise, and each lies inside its caller')
            last = rva
    if not names:
        raise SystemExit(f'{build}.phase_map: no phases')


def phase_map_literal(ident, manifest, lines):
    if 'phase_map' not in manifest:
        return '{}'
    routine = lambda r: f'{{{r["rva"]},{r["size"]},"{r["sha256"]}"}}'
    entries = []
    for k, phase in enumerate(manifest['phase_map']['phases']):
        sites = 'nullptr'
        if phase['sites']:
            sites = f'{ident}_phase_sites_{k}'
            lines.append(f'inline constexpr PhaseSite {sites}[]={{')
            lines += [f'    {{{s["rva"]},{routine(s["caller"])}}},' for s in phase['sites']]
            lines.append('};')
        entries.append(f'    {{"{phase["name"]}","{phase["subsystem"]}",{routine(phase["routine"])},{sites},'
                       f'{len(phase["sites"])},"{phase["entry_owner"]}",{phase["calls_per_day"]}}},')
    lines.append(f'inline constexpr PhaseEntry {ident}_phases[]={{')
    lines += entries
    lines.append('};')
    return f'{{{ident}_phases,{len(entries)}}}'


def map_end_guard_literal(manifest, mask):
    if not mask & FEATURES['map_end_guard']:
        return '{}'
    g = manifest['map_end_guard']
    r = g['merge_task']
    layout = ','.join(str(int(MAP_END_LAYOUT[k], 16) if isinstance(MAP_END_LAYOUT[k], str) else MAP_END_LAYOUT[k])
                      for k in ('context', 'head', 'chain', 'stride', 'slots', 'mask', 'extra'))
    return '{' + f'{{{r["rva"]},{r["size"]},"{r["sha256"]}"}},' + '{' + layout + '}}'


# The exact integer square root (src/isqrt_exact.hpp): every inlined Newton loop, found and proven by
# tools/isqrt_sites.py; the DLL checks each routine's hash and that each body ends in `jl loop`.
ISQRT_CAPACITY = 80


def check_isqrt_exact(build, g):
    name = f'{build}.isqrt_exact'
    sites = g['sites']
    if not 0 < len(sites) <= ISQRT_CAPACITY:
        raise SystemExit(f'{name}: {len(sites)} sites; the DLL holds 1 to {ISQRT_CAPACITY}')
    if g['routines'] != len({s['routine']['rva'] for s in sites}):
        raise SystemExit(f'{name}: the routine count disagrees with the sites')
    loops = set()
    for i, s in enumerate(sites):
        r = s['routine']
        hexnum(r['rva'], f'{name}.sites[{i}].routine.rva')
        if not isinstance(r['size'], int) or r['size'] <= 0 or not re.fullmatch(r'[0-9a-f]{64}', r['sha256']):
            raise SystemExit(f'{name}.sites[{i}]: bad routine')
        loop, exit_ = hexnum(s['loop'], f'{name}.sites[{i}].loop'), hexnum(s['exit'], f'{name}.sites[{i}].exit')
        if s['cover'] != 6 or not 20 <= s['body_length'] <= 64 or exit_ != loop + s['body_length'] + 2:
            raise SystemExit(f'{name}.sites[{i}]: the shape the DLL patches is a 6-byte cover and a 20 to 64 byte body')
        if not int(r['rva'], 16) <= loop < exit_ <= int(r['rva'], 16) + r['size']:
            raise SystemExit(f'{name}.sites[{i}]: the loop is outside its routine')
        regs = (s['n'], s['x'], s['p'])
        if len(set(regs)) != 3 or any(not 0 <= v <= 15 or v in (0, 2, 4) for v in regs):
            raise SystemExit(f'{name}.sites[{i}]: registers must be three distinct, none of rax, rdx, rsp')
        if loop in loops:
            raise SystemExit(f'{name}.sites[{i}]: a loop listed twice')
        loops.add(loop)


# The modifier value lookups (src/modifier_scan.hpp); tools/modifier_scan.py proves every value.
MODIFIER_SCAN_LAYOUT = ('container_ids', 'container_count', 'container_values', 'value_stride', 'type_stride',
                        'type_flags', 'capped_bit', 'cap')


def check_modifier_scan(build, s):
    name = f'{build}.modifier_scan'
    for routine in ('general', 'paired'):
        check_routine(f'{name}.{routine}', s[routine])
    hexnum(s['type_table'], f'{name}.type_table')
    hexnum(s['map'], f'{name}.map')
    for key in MODIFIER_SCAN_LAYOUT:
        if not isinstance(s[key], int) or s[key] < 0:
            raise SystemExit(f'{name}.{key} must be a non-negative integer')


def modifier_scan_literal(manifest, mask):
    if not mask & FEATURES['modifier_scan']:
        return '{}'
    s = manifest['modifier_scan']
    routine = lambda r: f'{{{r["rva"]},{r["size"]},"{r["sha256"]}"}}'
    return ('{' + f'{routine(s["general"])},{routine(s["paired"])},{s["type_table"]},{s["map"]},' +
            ','.join(str(s[key]) for key in MODIFIER_SCAN_LAYOUT) + '}')


def isqrt_exact_literal(manifest, mask):
    if not mask & FEATURES['isqrt_exact']:
        return '{}'
    sites = manifest['isqrt_exact']['sites']
    items = ','.join(f'{{{{{s["routine"]["rva"]},{s["routine"]["size"]},"{s["routine"]["sha256"]}"}},{s["loop"]},{s["exit"]},'
                     f'{s["n"]},{s["x"]},{s["p"]},{s["cover"]},{s["body_length"]}}}' for s in sites)
    return '{{' + items + '},' + str(len(sites)) + '}'


# Texture read-ahead (src/asset_read_ahead.hpp): the texture file load and the file calls it makes; tools/asset_read_ahead.py
# proves the five arguments, the open, the length through the PhysFS io, the read and the holder the close takes.
def check_asset_read_ahead(build, g):
    name = f'{build}.asset_read_ahead'
    for key in ('texture_load', 'file_open', 'file_read', 'file_close'):
        r = g[key]
        hexnum(r['rva'], f'{name}.{key}.rva')
        if not isinstance(r['size'], int) or r['size'] <= 0 or not re.fullmatch(r'[0-9a-f]{64}', r['sha256']):
            raise SystemExit(f'{name}.{key}: bad routine')
    # The facts the DLL relies on: a fifth argument from the caller's stack, a holder in the frame.
    if not isinstance(g['fifth_argument_offset'], int) or not isinstance(g['holder_offset'], int):
        raise SystemExit(f'{name}: the discovery facts are missing; review tools/asset_read_ahead.py')


def asset_read_ahead_literal(manifest, mask):
    if not mask & FEATURES['asset_read_ahead']:
        return '{}'
    g = manifest['asset_read_ahead']
    return '{' + ','.join(f'{{{g[k]["rva"]},{g[k]["size"]},"{g[k]["sha256"]}"}}'
                          for k in ('texture_load', 'file_open', 'file_read', 'file_close')) + '}'


def economic_id_check_literal(manifest, mask):
    """{id_table_rva, id_count_rva}: the engine's live-id table the economic pass checks each item against (4.6.1+)."""
    economic = manifest['routines'].get('economic_container_pass', {})
    if not mask & FEATURES['economic_batch'] or 'id_table_rva' not in economic:
        return '{0,0}'
    return f"{{{economic['id_table_rva']},{economic['id_count_rva']}}}"


# The retry loops (tools/spam_loops.py derives and proves them): in SpamLoopKind's order.
SPAM_LOOP_KINDS = ('name_pick', 'name_unique', 'species_name', 'species_traits')


def check_spam_loops(build, loops):
    name = f'{build}.spam_guard.loops'
    if len(loops) > 4 or len({l['kind'] for l in loops}) != len(loops):
        raise SystemExit(f'{name}: at most one loop of each kind')
    for loop in loops:
        where = f'{name}.{loop["kind"]}'
        if loop['kind'] not in SPAM_LOOP_KINDS:
            raise SystemExit(f'{where}: unknown kind')
        routine = loop['routine']
        start, size = hexnum(routine['rva'], where), routine['size']
        if not isinstance(size, int) or not 64 <= size <= 1 << 20 or not re.fullmatch(r'[0-9a-f]{64}', routine['sha256']):
            raise SystemExit(f'{where}.routine: size and sha256 required')
        site, length = hexnum(loop['site'], where), loop['length']
        original = bytes.fromhex(loop['original'])
        if not 5 <= length <= 16 or len(original) != length or hexnum(loop['resume'], where) != site + length:
            raise SystemExit(f'{where}: a 5- to 16-byte run that resumes at its end')
        if not start <= site < site + length <= start + size:
            raise SystemExit(f'{where}: the run lies outside its routine')
        for key in ('again', 'done'):
            if not start <= hexnum(loop[key], where) < start + size:
                raise SystemExit(f'{where}.{key}: outside its routine')
        if (loop['kind'] == 'species_name') != bool(hexnum(loop['lea_target'], where)):
            raise SystemExit(f'{where}: only species_name has a lea target')
        if loop['bound'] != 100:
            raise SystemExit(f'{where}: the reviewed loops try 100 times')


def spam_guard_literal(manifest, mask):
    if not mask & FEATURES['spam_guard']:
        return '{}'
    e = manifest['spam_guard']['ethics_repair']
    routine = lambda r: f'{{{r["rva"]},{r["size"]},"{r["sha256"]}"}}'
    loops = manifest['spam_guard'].get('loops', [])
    loop = lambda l: ('{{' + routine(l['routine']) + f',{l["site"]},{l["length"]},{{' +
                      ','.join(f'0x{b:02x}' for b in bytes.fromhex(l['original'])) + '}},' +
                      f'{l["again"]},{l["done"]},{l["lea_target"]},{SPAM_LOOP_KINDS.index(l["kind"])},{l["bound"]}}}')
    return ('{{' + ','.join(routine(e[k]) for k in ('caller', 'entry', 'pass_routine')) + ',' +
            ','.join(e[k] for k in SPAM_ETHICS_SITES) + ',' + ','.join(e[k] for k in SPAM_ETHICS_OFFSETS) +
            f',{e["pass_limit"]}}},{{' + ','.join(loop(l) for l in loops) + f'}},{len(loops)}}}')


def game_epoch_literal(manifest, mask):
    if not mask & FEATURES['weekly_ai'] or 'game_epoch' not in manifest:
        return '{}'
    routine = lambda r: f'{{{r["rva"]},{r["size"]},"{r["sha256"]}"}}'
    g = manifest['game_epoch']
    return '{' + routine(g['load_key']) + ',' + routine(g['new_game']) + '}'


def galaxy_offscreen_literal(manifest, mask):
    if not mask & FEATURES['galaxy_offscreen_skip']:
        return '{}'
    g = manifest['galaxy_offscreen_skip']
    routine = lambda r: f'{{{r["rva"]},{r["size"]},"{r["sha256"]}"}}'
    original = bytes.fromhex(g['run']['original'])
    run = ('{' + routine(g['update']) + f',{g["run"]["site"]},{len(original)},{{' + ','.join(f'0x{b:02x}' for b in original) + '}}')
    return ('{' + ','.join([routine(g[k]) for k in GALAXY_OFFSCREEN_ROUTINES] + [run, g['due'], g['skip']] +
                           [g[k] for k in GALAXY_OFFSCREEN_FIELDS] + [str(g['margin_px'])]) + '}')


def ai_update_caches_literal(manifest, mask):
    if not mask & FEATURES['rule_cache']:
        return '{}'
    c = manifest['ai_update_caches']
    routine = lambda r: f'{{{r["rva"]},{r["size"]},"{r["sha256"]}"}}'
    return '{' + ','.join(routine(c[name]) for name in AI_UPDATE_CACHE_ROUTINES) + '}'


def trace_body(build, target, dependencies):
    """Index of the dependency a forwarding entry jumps to, or -1. A forwarding entry has one external: the jump."""
    jumps = [e for e in target['externals'] if e['kind'] == 'jump']
    if not jumps:
        return -1
    if len(target['externals']) != 1:
        raise SystemExit(f'{build}: forwarding trace target {target["name"]} must have the jump as its only external')
    matches = [i for i, d in enumerate(dependencies) if d['rva'] == jumps[0]['target']]
    if len(matches) != 1:
        raise SystemExit(f'{build}: trace target {target["name"]} forwards to no reviewed dependency')
    return matches[0]


# What load() below asks of a manifest whose features are not all qualified, as data, for trim(): a port that leaves
# features off must also leave off what needs them. tests/test_trim_manifest.py holds these tables to load(): on every
# reviewed manifest, with any one feature (and with every owner of a section) left off, trim() gives a manifest load()
# and adapter_header() accept, and it leaves off nothing load() would have taken.
# A section load() refuses unless one of these features is qualified (its own feature, for the sections in the tuple).
SECTION_OWNERS = dict({s: (s,) for s in (
    'render_cap', 'research_cadence', 'country_write_watch', 'combat_skip_empty', 'fleet_power_cache',
    'fleet_upgrade_cache', 'fleet_reinforce_throttle', 'cursor_path_cache', 'tooltip_cache', 'mega_afford_cache',
    'tick_batch', 'modifier_cascade_gate', 'colony_monthly_batch', 'logistics_class_cache', 'ai_weight_cache',
    'pulse_spread', 'ai_threat_day_cache', 'galaxy_offscreen_skip', 'scripted_trigger_cache', 'ai_decisions_weekly',
    'engine_task_threads', 'mega_scores', 'component_weights', 'pass_grain', 'spam_guard', 'fleet_ceiling',
    'fleet_hibernate', 'script_watch', 'map_end_guard', 'isqrt_exact', 'resource_table_memo', 'strike_craft_speed',
    'strike_craft_skip', 'strike_angle_wrap', 'fixed_sine', 'ship_step_skip', 'tech_scan', 'aura_apply_skip',
    'hangar_refill', 'fleet_prefetch', 'combat_map_lean', 'daily_ship_prefetch', 'strike_craft_prefetch',
    'micro_prefetch', 'planet_icon_resources', 'asset_read_ahead', 'modifier_scan', 'mimalloc_heap', 'weekly_jobs',
    'fleet_trace')},
    trace=('task_trace',), defines=('define_tuning',), code_patches=CODE_PATCH_FEATURES, save_writer=('save_fast_writer',),
    save_format=('save_fast_format',), ship_daily=('ship_exp_idle', 'ai_ship_regen_weekly'), flag_scan=('flag_simd',),
    ai_update_caches=('rule_cache',), ai_build_plan=AI_BUILD_PLAN_FEATURES, numeric_fixes=('numeric_resource_amount',),
    save_sections=SAVE_SECTION_FEATURES, path_cache=PATH_CACHE_FEATURES)
# A section load() refuses unless every group has a qualified feature, whatever reads it.
SECTION_NEEDS = dict(game_epoch=[('weekly_ai',)], save_sections=[('save_fast_writer',)])
# A qualified feature load() refuses unless every group has a qualified feature.
_SHIP_DAILY = ('ship_exp_idle', 'ai_ship_regen_weekly')
FEATURE_NEEDS = dict({f: [('weekly_ai',)] for f in (
    'research_cadence', 'country_write_watch', 'fleet_power_cache', 'fleet_upgrade_cache', 'tooltip_cache',
    'cursor_path_cache', 'ship_exp_idle', 'ai_ship_regen_weekly', 'ai_weight_cache',
    'pulse_spread', 'ai_threat_day_cache', 'ai_decisions_weekly', 'spam_guard', 'fleet_ceiling', 'ai_unmet_monthly')
    + PATH_CACHE_FEATURES + AI_MID_FEATURES},
    # The logistics kernel is fleet trace task 114, checked against the fleet_trace section.
    logistics_class_cache=[('weekly_ai',), ('fleet_trace',)],
    path_keep_days=[('path_day_cache',)], rule_cache=[('ai_weight_cache',)], scripted_trigger_cache=[('ai_weight_cache',)],
    fleet_hibernate=[('weekly_ai',), _SHIP_DAILY], strike_craft_skip=[('strike_craft_speed',)],
    freed_block_guard=[('mimalloc_heap',)], save_split=[('save_fast_writer',)],
    war_front_cadence=[('weekly_ai',), ('logistics_class_cache',), _SHIP_DAILY],
    modifier_coalesce=[('modifier_cascade_gate',), ('weekly_ai',)], hangar_refill=[('ship_step_skip',)],
    combat_map_lean=[('combat_skip_empty',)],
    daily_ship_prefetch=[('fleet_hibernate',), ('ai_ship_regen_weekly',), ('weekly_ai',)])


def trim(manifest):
    """Leave off, in place, what load() refuses beside the features a manifest leaves off: every qualified feature that
    needs one left off (FEATURE_NEEDS) is disabled with the reason, every section no qualified feature keeps
    (SECTION_OWNERS, SECTION_NEEDS) is removed, and the `stable` list keeps only qualified features. Returns
    ({feature: reason}, [section]) for what it left off."""
    features = manifest['features']

    def on(name):
        return features[name]['state'] in QUALIFIED
    disabled, dropped = {}, []
    changed = True
    while changed:
        changed = False
        for name in FEATURES:
            missing = next((group for group in FEATURE_NEEDS.get(name, ()) if not any(on(g) for g in group)), None)
            if on(name) and missing:
                features[name]['state'] = 'disabled'
                disabled[name] = f'needs {" or ".join(missing)}, which this build leaves off'
                changed = True
        for section in list(manifest):
            owners = SECTION_OWNERS.get(section)
            if (owners is not None and not any(on(f) for f in owners)) or \
                    any(not any(on(g) for g in group) for group in SECTION_NEEDS.get(section, ())):
                del manifest[section]
                dropped.append(section)
                changed = True
        # A code patch names its own feature, and load() refuses one whose feature is not qualified.
        patches = manifest.get('code_patches', [])
        if any(not on(p['feature']) for p in patches):
            manifest['code_patches'] = [p for p in patches if on(p['feature'])]
            changed = True
    if 'stable' in manifest:
        manifest['stable']['features'] = [n for n in manifest['stable']['features'] if on(n)]
    return disabled, dropped


def load(path):
    manifest = json.loads(path.read_text(encoding='utf-8'))
    build = manifest['build_id']
    if manifest.get('schema') != 1 or path.parent.name != build:
        raise SystemExit(f'{path}: schema must be 1 and the folder must be named after build_id')
    identity = manifest['executable']
    if not re.fullmatch(r'[0-9a-f]{64}', identity['sha256']) or not build.endswith('_' + identity['sha256'][:8]):
        raise SystemExit(f'{build}: build_id must end with the executable hash prefix')
    if set(manifest['features']) != set(FEATURES):
        raise SystemExit(f'{build}: features must list exactly {sorted(FEATURES)}')
    for name, routine in manifest['routines'].items():
        if name not in ROUTINES:
            raise SystemExit(f'{build}: unknown routine {name}')
        check_routine(f'{build}.{name}', routine)
    mask = 0
    for feature, entry in manifest['features'].items():
        if entry.get('word', 1) not in (1, 2) or ('word' in entry) != (FEATURES[feature] > WORD_MASK) or \
                entry['bit'] << WORD_BITS * (entry.get('word', 1) - 1) != FEATURES[feature] or entry['state'] not in STATES:
            raise SystemExit(f'{build}.{feature}: wrong bit or unknown state {entry["state"]!r}')
        if entry['state'] in QUALIFIED:
            missing = [r for r in NEEDS[feature] if r not in manifest['routines']]
            if missing:
                raise SystemExit(f'{build}.{feature}: qualified without routines {missing}')
            mask |= FEATURES[feature]
    if mask & FEATURES['economic_batch']:
        economic = manifest['routines']['economic_container_pass']
        hexnum(economic['callback_rva'], f'{build} callback_rva')
        # Since 4.6.1 the pass skips an item whose id is not live in the engine's id table: both globals or neither.
        if ('id_table_rva' in economic) != ('id_count_rva' in economic):
            raise SystemExit(f'{build}: economic_container_pass names one of id_table_rva and id_count_rva')
        for key in ('id_table_rva', 'id_count_rva'):
            if key in economic:
                hexnum(economic[key], f'{build} {key}')
    if mask & FEATURES['task_context']:
        context = manifest['routines']['task_context_getter']
        if hexnum(context['pointer_offset'], 'pointer_offset') % 8 or hexnum(context['flags_offset'], 'flags_offset') % 4:
            raise SystemExit(f'{build}: task-context offsets must be naturally aligned')
    if mask & FEATURES['modifier_scratch']:
        scratch = manifest['routines']['modifier_scratch_getter']
        if hexnum(scratch['flags_offset'], 'flags_offset') % 4 or hexnum(scratch['entries_offset'], 'entries_offset') % 8:
            raise SystemExit(f'{build}: modifier-scratch offsets must be naturally aligned')
        if not isinstance(scratch['inline_count'], int) or not 0 < scratch['inline_count'] < 4096:
            raise SystemExit(f'{build}: modifier-scratch inline_count must be a small positive integer')
    if mask & FEATURES['task_trace']:
        trace = manifest['trace']
        if tuple(t['id'] for t in trace['targets']) != TRACE_IDS:
            raise SystemExit(f'{build}: trace targets must be ids {TRACE_IDS} in order')
        for target in trace['targets'] + trace['dependencies']:
            check_routine(f'{build}.trace.{target["name"]}', target)
        for target in trace['targets']:
            if target['arguments'] != (2 if target['id'] == RANGE_TRACE_ID else 1):
                raise SystemExit(f'{build}: trace target {target["id"]} has the wrong argument count')
        bodies = [trace_body(build, target, trace['dependencies']) for target in trace['targets']]
        if sorted(b for b in bodies if b >= 0) != list(range(len(trace['dependencies']))):
            raise SystemExit(f'{build}: every trace dependency must be the body of exactly one forwarding entry')
        gates = [hexnum(trace['flush_gates'][k], f'flush_gates.{k}') for k in ('disabled', 'busy', 'pending')]
        if len(set(gates)) != 3:
            raise SystemExit(f'{build}: flush gate flags must be distinct bytes')
        economic = manifest['routines']['economic_container_pass']
        if {k: trace['targets'][0][k] for k in ('rva', 'size', 'sha256')} != {k: economic[k] for k in ('rva', 'size', 'sha256')}:
            raise SystemExit(f'{build}: trace target 1 must be the economic wrapper')
    elif 'trace' in manifest:
        raise SystemExit(f'{build}: trace data present while task tracing is not qualified')
    if mask & FEATURES['define_tuning']:
        check_defines(build, manifest['defines'])
    elif 'defines' in manifest:
        raise SystemExit(f'{build}: define data present while define tuning is not qualified')
    if mask & FEATURES['fleet_trace']:
        check_fleet_trace(build, manifest['fleet_trace'])
    elif 'fleet_trace' in manifest:
        raise SystemExit(f'{build}: fleet trace data present while fleet tracing is not qualified')
    if 'weekly_ai' in manifest:
        check_weekly_ai(build, manifest['weekly_ai'])
    elif mask & FEATURES['weekly_ai']:
        raise SystemExit(f'{build}: weekly AI qualified without its weekly_ai section')
    if mask & FEATURES['weekly_jobs']:
        check_weekly_jobs(build, manifest['weekly_jobs'], manifest)
    elif 'weekly_jobs' in manifest:
        raise SystemExit(f'{build}: weekly jobs data present while weekly jobs is not qualified')
    if any(mask & FEATURES[f] for f in CODE_PATCH_FEATURES):
        check_code_patches(build, manifest['code_patches'], mask)
    elif 'code_patches' in manifest:
        raise SystemExit(f'{build}: code patch data present while no code patch feature is qualified')
    if mask & FEATURES['render_cap']:
        check_render_cap(build, manifest['render_cap'])
    elif 'render_cap' in manifest:
        raise SystemExit(f'{build}: render cap data present while the render cap is not qualified')
    if mask & FEATURES['research_cadence']:
        check_research_cadence(build, manifest['research_cadence'], manifest, mask)
    elif 'research_cadence' in manifest:
        raise SystemExit(f'{build}: research cadence data present while research cadence is not qualified')
    if mask & FEATURES['country_write_watch']:
        check_country_write_watch(build, manifest['country_write_watch'], mask)
    elif 'country_write_watch' in manifest:
        raise SystemExit(f'{build}: country write watch data present while the feature is not qualified')
    if mask & FEATURES['combat_skip_empty']:
        check_combat_skip_empty(build, manifest['combat_skip_empty'])
    elif 'combat_skip_empty' in manifest:
        raise SystemExit(f'{build}: combat skip-empty data present while the feature is not qualified')
    if mask & FEATURES['fleet_power_cache']:
        check_fleet_power_cache(build, manifest['fleet_power_cache'], mask)
    elif 'fleet_power_cache' in manifest:
        raise SystemExit(f'{build}: fleet power cache data present while the feature is not qualified')
    if mask & FEATURES['fleet_upgrade_cache']:
        check_fleet_upgrade_cache(build, manifest['fleet_upgrade_cache'], mask)
    elif 'fleet_upgrade_cache' in manifest:
        raise SystemExit(f'{build}: fleet upgrade cache data present while the feature is not qualified')
    if mask & FEATURES['fleet_reinforce_throttle']:
        check_fleet_reinforce_throttle(build, manifest['fleet_reinforce_throttle'])
    elif 'fleet_reinforce_throttle' in manifest:
        raise SystemExit(f'{build}: reinforce throttle data present while the feature is not qualified')
    if mask & FEATURES['cursor_path_cache']:
        check_cursor_path_cache(build, manifest['cursor_path_cache'], mask)
    elif 'cursor_path_cache' in manifest:
        raise SystemExit(f'{build}: cursor path cache data present while the feature is not qualified')
    if mask & FEATURES['tooltip_cache']:
        check_tooltip_cache(build, manifest['tooltip_cache'], mask)
    elif 'tooltip_cache' in manifest:
        raise SystemExit(f'{build}: tooltip cache data present while the feature is not qualified')
    if mask & FEATURES['mega_afford_cache']:
        check_mega_afford_cache(build, manifest['mega_afford_cache'])
    elif 'mega_afford_cache' in manifest:
        raise SystemExit(f'{build}: megastructure affordability data present while the feature is not qualified')
    if mask & FEATURES['tick_batch']:
        check_tick_batch(build, manifest['tick_batch'])
    elif 'tick_batch' in manifest:
        raise SystemExit(f'{build}: tick batching data present while the feature is not qualified')
    if mask & FEATURES['save_fast_writer']:
        check_save_writer(build, manifest['save_writer'])
    elif 'save_writer' in manifest:
        raise SystemExit(f'{build}: save writer data present while the fast save writer is not qualified')
    if mask & FEATURES['save_fast_format']:
        check_save_format(build, manifest['save_format'])
    elif 'save_format' in manifest:
        raise SystemExit(f'{build}: save format data present while the fast save formats are not qualified')
    if mask & FEATURES['modifier_cascade_gate']:
        check_cascade_gate(build, manifest['modifier_cascade_gate'])
    elif 'modifier_cascade_gate' in manifest:
        raise SystemExit(f'{build}: cascade gate data present while the feature is not qualified')
    if mask & (FEATURES['ship_exp_idle'] | FEATURES['ai_ship_regen_weekly']):
        check_ship_daily(build, manifest['ship_daily'], mask)
    elif 'ship_daily' in manifest:
        raise SystemExit(f'{build}: ship daily data present while neither ship daily feature is qualified')
    if mask & FEATURES['colony_monthly_batch']:
        check_colony_batch(build, manifest['colony_monthly_batch'])
    elif 'colony_monthly_batch' in manifest:
        raise SystemExit(f'{build}: colony batch data present while the feature is not qualified')
    if mask & FEATURES['flag_simd']:
        check_flag_scan(build, manifest['flag_scan'])
    elif 'flag_scan' in manifest:
        raise SystemExit(f'{build}: flag scan data present while neither flag feature is qualified')
    if mask & FEATURES['logistics_class_cache']:
        check_logistics(build, manifest['logistics_class_cache'], mask, manifest)
    elif 'logistics_class_cache' in manifest:
        raise SystemExit(f'{build}: logistics cache data present while the feature is not qualified')
    if mask & FEATURES['ai_weight_cache']:
        check_ai_weight(build, manifest['ai_weight_cache'], mask)
    elif 'ai_weight_cache' in manifest:
        raise SystemExit(f'{build}: AI weight cache data present while the feature is not qualified')
    if mask & FEATURES['rule_cache']:
        check_ai_update_caches(build, manifest['ai_update_caches'], mask)
    elif 'ai_update_caches' in manifest:
        raise SystemExit(f'{build}: rule cache data present while the feature is not qualified')
    if mask & sum(FEATURES[f] for f in AI_MID_FEATURES):
        check_ai_mid_fixes(build, manifest['ai_mid_fixes'], mask)
    if mask & sum(FEATURES[f] for f in AI_BUILD_PLAN_FEATURES):
        check_ai_build_plan(build, manifest['ai_build_plan'])
    elif 'ai_build_plan' in manifest:
        raise SystemExit(f'{build}: build plan data present while neither feature is qualified')
    if mask & FEATURES['numeric_resource_amount']:
        check_numeric_fixes(build, manifest['numeric_fixes'], 16 if identity.get('format') == 'elf' else 4)
    elif 'numeric_fixes' in manifest:
        raise SystemExit(f'{build}: numeric fix data present while no numeric fix is qualified')
    if mask & FEATURES['pulse_spread']:
        check_pulse_spread(build, manifest['pulse_spread'], mask)
    elif 'pulse_spread' in manifest:
        raise SystemExit(f'{build}: pulse spread data present while the feature is not qualified')
    if mask & FEATURES['ai_threat_day_cache']:
        check_threat_cache(build, manifest['ai_threat_day_cache'], mask)
    elif 'ai_threat_day_cache' in manifest:
        raise SystemExit(f'{build}: threat cache data present while the feature is not qualified')
    if mask & FEATURES['galaxy_offscreen_skip']:
        check_galaxy_offscreen(build, manifest['galaxy_offscreen_skip'])
    elif 'galaxy_offscreen_skip' in manifest:
        raise SystemExit(f'{build}: galaxy off-screen data present while the feature is not qualified')
    if mask & FEATURES['scripted_trigger_cache']:
        check_scripted_trigger(build, manifest['scripted_trigger_cache'], mask)
    elif 'scripted_trigger_cache' in manifest:
        raise SystemExit(f'{build}: scripted trigger cache data present while the feature is not qualified')
    if mask & FEATURES['ai_decisions_weekly']:
        check_ai_decisions(build, manifest['ai_decisions_weekly'], mask)
    elif 'ai_decisions_weekly' in manifest:
        raise SystemExit(f'{build}: AI decisions data present while the feature is not qualified')
    if mask & FEATURES['engine_task_threads']:
        check_engine_task_threads(build, manifest['engine_task_threads'])
    elif 'engine_task_threads' in manifest:
        raise SystemExit(f'{build}: engine task threads data present while the feature is not qualified')
    if mask & FEATURES['mega_scores']:
        check_mega_scores(build, manifest['mega_scores'])
    elif 'mega_scores' in manifest:
        raise SystemExit(f'{build}: megastructure placement scores data present while the feature is not qualified')
    if mask & FEATURES['component_weights']:
        check_component_weights(build, manifest['component_weights'])
    elif 'component_weights' in manifest:
        raise SystemExit(f'{build}: component weights data present while the feature is not qualified')
    if mask & FEATURES['pass_grain']:
        check_pass_grain(build, manifest['pass_grain'])
    elif 'pass_grain' in manifest:
        raise SystemExit(f'{build}: pass grain data present while the feature is not qualified')
    if 'game_epoch' in manifest:
        check_game_epoch(build, manifest['game_epoch'], mask)
    if mask & FEATURES['spam_guard']:
        check_spam_guard(build, manifest['spam_guard'], mask)
        check_spam_loops(build, manifest['spam_guard'].get('loops', []))
    elif 'spam_guard' in manifest:
        raise SystemExit(f'{build}: spam guard data present while the feature is not qualified')
    if mask & FEATURES['fleet_ceiling']:
        check_fleet_ceiling(build, manifest['fleet_ceiling'], mask)
    elif 'fleet_ceiling' in manifest:
        raise SystemExit(f'{build}: fleet ceiling data present while the feature is not qualified')
    if mask & FEATURES['fleet_hibernate']:
        check_fleet_hibernate(build, manifest['fleet_hibernate'], mask)
    elif 'fleet_hibernate' in manifest:
        raise SystemExit(f'{build}: fleet hibernation data present while the feature is not qualified')
    if mask & FEATURES['script_watch']:
        check_script_watch(build, manifest['script_watch'])
    elif 'script_watch' in manifest:
        raise SystemExit(f'{build}: script watch data present while the feature is not qualified')
    if mask & FEATURES['map_end_guard']:
        check_map_end_guard(build, manifest['map_end_guard'])
    elif 'map_end_guard' in manifest:
        raise SystemExit(f'{build}: map end guard data present while the feature is not qualified')
    if mask & FEATURES['isqrt_exact']:
        check_isqrt_exact(build, manifest['isqrt_exact'])
    elif 'isqrt_exact' in manifest:
        raise SystemExit(f'{build}: square root data present while the feature is not qualified')
    if mask & FEATURES['resource_table_memo']:
        check_resource_table_memo(build, manifest['resource_table_memo'])
    elif 'resource_table_memo' in manifest:
        raise SystemExit(f'{build}: resource table memo data present while the feature is not qualified')
    if mask & FEATURES['strike_craft_speed']:
        check_strike_craft_speed(build, manifest['strike_craft_speed'])
    elif 'strike_craft_speed' in manifest:
        raise SystemExit(f'{build}: strike craft speed data present while the feature is not qualified')
    if mask & FEATURES['strike_craft_skip']:
        if not mask & FEATURES['strike_craft_speed']:
            raise SystemExit(f'{build}.strike_craft_skip: needs strike_craft_speed qualified (its pass makes the decisions)')
        check_strike_craft_skip(build, manifest['strike_craft_skip'], manifest['strike_craft_speed'])
    elif 'strike_craft_skip' in manifest:
        raise SystemExit(f'{build}: strike craft skip data present while the feature is not qualified')
    if mask & FEATURES['strike_angle_wrap']:
        check_strike_angle_wrap(build, manifest['strike_angle_wrap'])
    elif 'strike_angle_wrap' in manifest:
        raise SystemExit(f'{build}: strike angle wrap data present while the feature is not qualified')
    if mask & FEATURES['fixed_sine']:
        check_fixed_sine(build, manifest['fixed_sine'])
    elif 'fixed_sine' in manifest:
        raise SystemExit(f'{build}: fixed sine data present while the feature is not qualified')
    if mask & FEATURES['ship_step_skip']:
        check_ship_step_skip(build, manifest['ship_step_skip'])
    elif 'ship_step_skip' in manifest:
        raise SystemExit(f'{build}: ship step skip data present while the feature is not qualified')
    if mask & FEATURES['tech_scan']:
        check_tech_scan(build, manifest['tech_scan'])
    elif 'tech_scan' in manifest:
        raise SystemExit(f'{build}: tech scan data present while the feature is not qualified')
    if mask & FEATURES['aura_apply_skip']:
        check_aura_apply_skip(build, manifest['aura_apply_skip'])
    elif 'aura_apply_skip' in manifest:
        raise SystemExit(f'{build}: aura apply skip data present while the feature is not qualified')
    if mask & FEATURES['hangar_refill']:
        if not mask & FEATURES['ship_step_skip']:
            raise SystemExit(f'{build}: hangar refill offered without ship step skip')
        check_hangar_refill(build, manifest['hangar_refill'])
    elif 'hangar_refill' in manifest:
        raise SystemExit(f'{build}: hangar refill data present while the feature is not qualified')
    if mask & FEATURES['fleet_prefetch']:
        check_fleet_prefetch(build, manifest['fleet_prefetch'])
    elif 'fleet_prefetch' in manifest:
        raise SystemExit(f'{build}: fleet prefetch data present while the feature is not qualified')
    if mask & FEATURES['combat_map_lean']:
        if not mask & FEATURES['combat_skip_empty']:
            raise SystemExit(f'{build}: combat_map_lean is qualified without combat_skip_empty')
        check_combat_map_lean(build, manifest['combat_map_lean'])
    elif 'combat_map_lean' in manifest:
        raise SystemExit(f'{build}: combat map lean data present while the feature is not qualified')
    if mask & FEATURES['daily_ship_prefetch']:
        for needed in ('fleet_hibernate', 'ai_ship_regen_weekly', 'weekly_ai'):
            if not mask & FEATURES[needed]:
                raise SystemExit(f'{build}: daily_ship_prefetch reads the {needed} layout, which is not qualified')
        check_daily_ship_prefetch(build, manifest['daily_ship_prefetch'])
    elif 'daily_ship_prefetch' in manifest:
        raise SystemExit(f'{build}: daily ship prefetch data present while the feature is not qualified')
    if mask & FEATURES['strike_craft_prefetch']:
        check_strike_craft_prefetch(build, manifest['strike_craft_prefetch'])
    elif 'strike_craft_prefetch' in manifest:
        raise SystemExit(f'{build}: strike craft prefetch data present while the feature is not qualified')
    if mask & FEATURES['micro_prefetch']:
        check_micro_prefetch(build, manifest['micro_prefetch'])
    elif 'micro_prefetch' in manifest:
        raise SystemExit(f'{build}: micro prefetch data present while the feature is not qualified')
    if mask & FEATURES['planet_icon_resources']:
        check_planet_icon_resources(build, manifest['planet_icon_resources'])
    elif 'planet_icon_resources' in manifest:
        raise SystemExit(f'{build}: planet icon resources data present while the feature is not qualified')
    if mask & FEATURES['asset_read_ahead']:
        check_asset_read_ahead(build, manifest['asset_read_ahead'])
    elif 'asset_read_ahead' in manifest:
        raise SystemExit(f'{build}: texture read-ahead data present while the feature is not qualified')
    if mask & FEATURES['modifier_scan']:
        check_modifier_scan(build, manifest['modifier_scan'])
    elif 'modifier_scan' in manifest:
        raise SystemExit(f'{build}: modifier scan data present while the feature is not qualified')
    # The freed-block guard lives inside the mimalloc heap hooks and hooks nothing of its own.
    if mask & FEATURES['freed_block_guard'] and not mask & FEATURES['mimalloc_heap']:
        raise SystemExit(f'{build}.freed_block_guard: needs mimalloc_heap qualified (it serves blocks inside its hooks)')
    if mask & FEATURES['save_split'] and 'save_sections' not in manifest:
        raise SystemExit(f'{build}.save_split: needs the save_sections data')
    if 'save_sections' in manifest:
        if not mask & sum(FEATURES[f] for f in SAVE_SECTION_FEATURES):
            raise SystemExit(f'{build}: save section data present while neither the save split nor the write watch is qualified')
        check_save_sections(build, manifest['save_sections'], mask)
    if 'phase_map' in manifest:
        check_phase_map(build, manifest['phase_map'])
    if mask & sum(FEATURES[f] for f in PATH_CACHE_FEATURES):
        check_path_cache(build, manifest['path_cache'], mask)
    elif 'path_cache' in manifest:
        raise SystemExit(f'{build}: path cache data present while neither feature is qualified')
    # check_path_cache checks it too, but only runs while a path cache feature is qualified.
    if mask & FEATURES['path_keep_days'] and not mask & FEATURES['path_day_cache']:
        raise SystemExit(f'{build}.path_keep_days: needs path_day_cache qualified (it extends its key)')
    # War fronts read the ship daily layout's fleet fields and the logistics layout's system chain, for the weekly gates.
    front_needs = FEATURES['weekly_ai'] | FEATURES['logistics_class_cache']
    if mask & FEATURES['war_front_cadence'] and ((mask & front_needs) != front_needs or
                                                 not mask & (FEATURES['ship_exp_idle'] | FEATURES['ai_ship_regen_weekly'])):
        raise SystemExit(f'{build}.war_front_cadence: needs weekly_ai, logistics_class_cache and the ship daily data qualified')
    unmet_needs = FEATURES['weekly_ai']
    if mask & FEATURES["ai_unmet_monthly"] and (mask & unmet_needs) != unmet_needs:
        raise SystemExit(f'{build}.ai_unmet_monthly: needs weekly_ai qualified')
    coalesce_needs = FEATURES['modifier_cascade_gate'] | FEATURES['weekly_ai']
    if mask & FEATURES['modifier_coalesce'] and (mask & coalesce_needs) != coalesce_needs:
        raise SystemExit(f'{build}.modifier_coalesce: needs modifier_cascade_gate and weekly_ai qualified')
    if mask & FEATURES['mimalloc_heap']:
        check_mimalloc_heap(build, manifest['mimalloc_heap'])
    elif 'mimalloc_heap' in manifest:
        raise SystemExit(f'{build}: heap data present while the feature is not qualified')
    if GUARD in manifest['routines']:
        guard = manifest['routines'][GUARD]
        global_rva = hexnum(guard['global_rva'], f'{build} {GUARD}.global_rva')
        hexnum(guard['flag_offset'], f'{build} {GUARD}.flag_offset')
        rips = [e for e in guard['externals'] if e['kind'] == 'rip']
        others = [e for e in guard['externals'] if e['kind'] != 'rip']
        getter = guard.get('flag_getter')
        if getter:
            check_routine(f'{build}.{GUARD}.flag_getter', getter)
        expected = [('call', getter['rva'])] if getter else []
        if len(rips) != 1 or [(e['kind'], e['target']) for e in others] != expected or \
                int(rips[0]['target'], 16) != global_rva or (getter and getter['externals']):
            raise SystemExit(f'{build}: {GUARD} must have exactly one RIP load of global_rva and at most the call of its '
                             'flag_getter, a leaf')
    elif mask & ~sum(FEATURES[f] for f in SERIAL_FEATURES) >= PARALLEL_FEATURES_FROM:
        raise SystemExit(f'{build}: parallel features need the {GUARD} guard routine')
    return manifest, mask


def routine_literal(manifest, name, mask):
    """A routine the build actually uses, or an empty entry when no qualified feature needs it."""
    used = any(mask & FEATURES[f] and name in NEEDS[f] for f in FEATURES)
    if not used:
        return '{}'
    r = manifest['routines'][name]
    return f'{{{r["rva"]},{r["size"]},"{r["sha256"]}"}}'


def guard_literal(manifest):
    """The multiplayer guard, or an empty one when the build has none (it then offers no parallel feature)."""
    guard = manifest['routines'].get(GUARD)
    if not guard:
        return '{}'
    return (f'{{{{{guard["rva"]},{guard["size"]},"{guard["sha256"]}"}},'
            f'{guard["global_rva"]},{guard["flag_offset"]}}}')


def stable_lines(manifest, mask):
    """The stable release's set (the manifest's `stable` list) as the adapter's last two words; none without a list."""
    if 'stable' not in manifest:
        return []
    value = 0
    for name in manifest['stable']['features']:
        if name not in FEATURES:
            raise SystemExit(f"{manifest['build_id']}.stable: unknown feature {name}")
        if not mask & FEATURES[name]:
            raise SystemExit(f"{manifest['build_id']}.stable: {name} is not qualified on this build")
        value |= FEATURES[name]
    return [f'    ,{value & WORD_MASK:#x}ull,{value >> WORD_BITS:#x}ull']


def adapter_header(manifest, mask):
    build = manifest['build_id']
    ident = 'build_' + build
    identity = manifest['executable']
    lines = [f'// Generated by tools/generate_build_adapters.py from research/builds/{build}/manifest.json.',
             '// Edit the reviewed manifest, never this file.', '#pragma once', '#include "../../build_adapter.hpp"',
             'namespace smt::adapters {']
    trace_targets = trace_dependencies = 'nullptr'
    trace_counts = '0,0'
    flush = '{}'
    if mask & FEATURES['task_trace']:
        trace = manifest['trace']
        lines.append(f'inline constexpr TraceTarget {ident}_trace_targets[]={{')
        lines += [f'    {{{t["id"]},"{t["name"]}",{t["rva"]},{t["size"]},"{t["sha256"]}",'
                  f'{trace_body(build, t, trace["dependencies"])}}},' for t in trace['targets']]
        lines += ['};', f'inline constexpr TraceTarget {ident}_trace_dependencies[]={{']
        lines += [f'    {{0,"{t["name"]}",{t["rva"]},{t["size"]},"{t["sha256"]}",-1}},' for t in trace['dependencies']]
        lines.append('};')
        trace_targets, trace_dependencies = f'{ident}_trace_targets', f'{ident}_trace_dependencies'
        trace_counts = f'{len(trace["targets"])},{len(trace["dependencies"])}'
        gates = trace['flush_gates']
        flush = f'{{{gates["disabled"]},{gates["busy"]},{gates["pending"]}}}'
    economic_callback = manifest['routines']['economic_container_pass']['callback_rva'] if mask & FEATURES['economic_batch'] else '0'
    context = manifest['routines'].get('task_context_getter', {})
    flags, pointer = (context['flags_offset'], context['pointer_offset']) if mask & FEATURES['task_context'] else ('0', '0')
    scratch = manifest['routines'].get('modifier_scratch_getter', {})
    scratch_layout = (f'{{{scratch["flags_offset"]},{scratch["entries_offset"]},{scratch["inline_count"]}}}'
                      if mask & FEATURES['modifier_scratch'] else '{}')
    defines, define_count, readers = 'nullptr', 0, '{}'
    if mask & FEATURES['define_tuning']:
        values = manifest['defines']['values']
        kind = dict(int32='DefineKind::int32', fixed64='DefineKind::fixed64')
        lines.append(f'inline constexpr DefineTuning {ident}_defines[]={{')
        lines += [f'    {{"{v["name"]}",{{{v["thunk"]["rva"]},{v["thunk"]["size"]},"{v["thunk"]["sha256"]}"}},'
                  f'{v["global_rva"]},{kind[v["kind"]]},{v["vanilla"]},{v["tuned"]}}},' for v in values]
        lines.append('};')
        defines, define_count = f'{ident}_defines', len(values)
        r = manifest['defines']['readers']
        readers = '{' + ','.join(f'{{{r[k]["rva"]},{r[k]["size"]},"{r[k]["sha256"]}"}}' for k in DEFINE_KINDS) + '}'
    fleet_traces, fleet_trace_count = 'nullptr', 0
    if mask & FEATURES['fleet_trace']:
        targets = manifest['fleet_trace']['targets']
        lines.append(f'inline constexpr FleetTraceTarget {ident}_fleet_traces[]={{')
        lines += [f'    {{{t["id"]},"{t["name"]}",{t["rva"]},{t["size"]},"{t["sha256"]}",{FLEET_TRACE_ABIS.index(t["abi"])}}},'
                  for t in targets]
        lines.append('};')
        fleet_traces, fleet_trace_count = f'{ident}_fleet_traces', len(targets)
    code_patches = code_patch_literal(ident, manifest, mask, lines)
    fleet_power = fleet_power_cache_literal(ident, manifest, mask, lines)
    fleet_upgrade = fleet_upgrade_cache_literal(ident, manifest, mask, lines)
    fleet_reinforce = fleet_reinforce_throttle_literal(ident, manifest, mask, lines)
    cursor_path = cursor_path_cache_literal(ident, manifest, mask, lines)
    cascade_gate = cascade_gate_literal(ident, manifest, mask, lines)
    colony_batch = colony_batch_literal(ident, manifest, mask, lines)
    write_watch = country_write_watch_literal(ident, manifest, mask, lines)
    path_cache = path_cache_literal(ident, manifest, mask, lines)
    grain = pass_grain_literal(ident, manifest, mask, lines)
    save_sections = save_sections_literal(ident, manifest, mask, lines)
    phase_map = phase_map_literal(ident, manifest, lines)
    lines += [f'inline constexpr BuildAdapter {ident}{{',
              f'    "{build}","{manifest["game_label"]}","{identity["sha256"]}",{identity["image_size"]},{identity["timestamp"]},',
              f'    {mask & WORD_MASK}ull,{mask >> WORD_BITS}ull,',
              f'    {write_watch},',
              f'    {routine_literal(manifest, "byte_compare", mask)},',
              f'    {routine_literal(manifest, "string_equal", mask)},',
              f'    {routine_literal(manifest, "economic_container_pass", mask)},{economic_callback},',
              f'    {routine_literal(manifest, "task_context_getter", mask)},{{{flags},{pointer}}},',
              f'    {routine_literal(manifest, "modifier_scratch_getter", mask)},{scratch_layout},',
              f'    {routine_literal(manifest, "resource_scale", mask)},',
              f'    {trace_targets},{trace_dependencies},{trace_counts},{flush},',
              f'    {guard_literal(manifest)},',
              f'    {defines},{define_count},{readers},',
              f'    {fleet_traces},{fleet_trace_count},',
              f'    {weekly_ai_literal(manifest, mask)},',
              f'    {code_patches},',
              f'    {render_cap_literal(manifest, mask)},',
              f'    {weekly_jobs_literal(manifest, mask)},',
              f'    {research_cadence_literal(manifest, mask)},',
              f'    {combat_skip_empty_literal(manifest, mask)},',
              f'    {fleet_power},',
              f'    {mega_afford_cache_literal(manifest, mask)},',
              f'    {save_writer_literal(manifest, mask)},',
              f'    {tick_batch_literal(manifest, mask)},',
              f'    {fleet_upgrade},',
              f'    {fleet_reinforce},',
              f'    {save_format_literal(manifest, mask)},',
              f'    {mimalloc_heap_literal(manifest, mask)},',
              f'    {tooltip_cache_literal(manifest, mask)},',
              f'    {cursor_path},',
              f'    {cascade_gate},',
              f'    {colony_batch},',
              f'    {ship_daily_literal(manifest, mask)},',
              f'    {flag_scan_literal(manifest, mask)},',
              f'    {ai_weight_literal(manifest, mask)},',
              f'    {logistics_literal(manifest, mask)},',
              f'    {path_cache},',
              f'    {ai_update_caches_literal(manifest, mask)},',
              f'    {ai_mid_fixes_literal(manifest, mask)},',
              f'    {ai_build_plan_literal(manifest, mask)},',
              f'    {numeric_fixes_literal(manifest, mask)},',
              f'    {pulse_spread_literal(manifest, mask)},',
              f'    {threat_cache_literal(manifest, mask)},',
              f'    {galaxy_offscreen_literal(manifest, mask)},',
              f'    {scripted_trigger_literal(manifest, mask)},',
              f'    {save_sections},',
              f'    {game_epoch_literal(manifest, mask)},',
              f'    {spam_guard_literal(manifest, mask)},',
              f'    {economic_id_check_literal(manifest, mask)},',
              f'    {script_watch_literal(manifest, mask)},',
              f'    {fleet_ceiling_literal(manifest, mask)},',
              f'    {fleet_hibernate_literal(manifest, mask)},',
              f'    {map_end_guard_literal(manifest, mask)},',
              f'    {isqrt_exact_literal(manifest, mask)},',
              f'    {asset_read_ahead_literal(manifest, mask)},',
              f'    {modifier_scan_literal(manifest, mask)},',
              f'    {resource_table_memo_literal(manifest, mask)},',
              f'    {strike_craft_speed_literal(manifest, mask)},',
              f'    {ship_step_skip_literal(manifest, mask)},',
              f'    {aura_apply_skip_literal(manifest, mask)},',
              f'    {planet_icon_resources_literal(manifest, mask)},',
              f'    {phase_map},',
              f'    {tech_scan_literal(manifest, mask)},',
              f'    {ai_decisions_literal(manifest, mask)},',
              f'    {hangar_refill_literal(manifest, mask)},',
              f'    {engine_task_threads_literal(manifest, mask)},',
              f'    {mega_scores_literal(manifest, mask)},',
              f'    {component_weights_literal(manifest, mask)},',
              f'    {grain},',
              f'    {strike_craft_skip_literal(manifest, mask)},',
              f'    {strike_angle_wrap_literal(manifest, mask)},',
              f'    {fixed_sine_literal(manifest, mask)},',
              f'    {fleet_prefetch_literal(manifest, mask)},',
              f'    {micro_prefetch_literal(manifest, mask)},',
              f'    {combat_map_lean_literal(manifest, mask)}',
              f'    ,{daily_ship_prefetch_literal(manifest, mask)}',
              f'    ,{strike_craft_prefetch_literal(manifest, mask)}',
              *stable_lines(manifest, mask), '};', '}']
    return ident, '\n'.join(lines) + '\n'


# The start-up failure report (src/start_report.hpp) names the features whose reviewed code holds a failing address: every
# range a manifest section reviews or writes, with its owner. A dict with `rva` and `size` is a routine; one with
# `site` is a patched site, `length` bytes long or as long as its `original` bytes. A code patch names its own
# feature; the core routines are named by their key; any other section by its name. `externals` are what a routine
# reads or calls, not what it is, so they are left out.
SPAN_SKIP = {'schema', 'build_id', 'game_label', 'executable', 'features', 'stable'}
SPAN_HEX = re.compile(r'0x[0-9a-fA-F]+')
SPAN_BYTES = re.compile(r'(?:[0-9a-fA-F]{2})+')


def span_number(value):
    if isinstance(value, int) and not isinstance(value, bool):
        return value
    if isinstance(value, str) and SPAN_HEX.fullmatch(value):
        return int(value, 16)
    return None


def feature_spans(manifest):
    spans = set()

    def walk(node, owner):
        if isinstance(node, dict):
            named = node.get('feature')
            own = named if isinstance(named, str) and named in FEATURES else owner
            rva, size = span_number(node.get('rva')), node.get('size')
            if rva and isinstance(size, int) and not isinstance(size, bool) and size > 0:
                spans.add((rva, size, own))
            site = span_number(node.get('site'))
            if site:
                length, original = node.get('length'), node.get('original')
                if not isinstance(length, int) or isinstance(length, bool):
                    length = len(original) // 2 if isinstance(original, str) and SPAN_BYTES.fullmatch(original) else 1
                spans.add((site, max(1, length), own))
            for key, value in node.items():
                if key != 'externals':
                    walk(value, own)
        elif isinstance(node, list):
            for value in node:
                walk(value, owner)

    for section, node in manifest.items():
        if section in SPAN_SKIP:
            continue
        if section == 'routines' and isinstance(node, dict):
            for name, routine in node.items():
                walk(routine, name)
        else:
            walk(node, section)
    return sorted(spans)


def feature_spans_header(manifests):
    lines = ['// Generated by tools/generate_build_adapters.py from research/builds/*/manifest.json: every range a',
             '// manifest section reviews or writes, by owner (src/start_report.hpp). Edit the manifests, never this file.',
             '#pragma once', '#include "../start_report.hpp"', 'namespace smt::adapters {']
    index = []
    for manifest in manifests:
        build = manifest['build_id']
        spans = feature_spans(manifest)
        lines.append(f'inline constexpr FeatureSpan spans_{build}[]={{')
        for rva, size, owner in spans:
            bits = FEATURES.get(owner, 0)
            lines.append(f'    {{{rva:#x},{size},"{owner}",{bits & WORD_MASK:#x}ull,{bits >> WORD_BITS:#x}ull}},')
        lines.append('};')
        index.append(f'{{"{build}",adapters::spans_{build},{len(spans)}}}')
    lines += ['}', 'namespace smt {', f'inline constexpr BuildSpans feature_spans[]={{{",".join(index)}}};', '}']
    return '\n'.join(lines) + '\n'


def write_index(file_name, title, entries):
    index = [f'// Generated by tools/generate_build_adapters.py. {title}', '#pragma once']
    index += [f'#include "{build}/adapter.generated.hpp"' for build, _ in entries]
    index += ['namespace smt {',
              f'inline constexpr const BuildAdapter* supported_builds[]={{{",".join(name for _, name in entries)}}};', '}']
    (ADAPTERS / file_name).write_text('\n'.join(index) + '\n', encoding='utf-8', newline='\n')


def main():
    manifests = sorted(BUILDS.glob('*/manifest.json'))
    if not manifests:
        raise SystemExit('No reviewed manifests in research/builds')
    entries = dict(pe=[], elf=[])
    seen = set()
    loaded = []
    for path in manifests:
        manifest, mask = load(path)
        image_format = manifest['executable'].get('format', 'pe')
        if image_format not in entries:
            raise SystemExit(f'{path}: unknown executable format {image_format!r}')
        if image_format == 'pe':
            loaded.append(manifest)
        if manifest['executable']['sha256'] in seen:
            raise SystemExit(f'Duplicate executable hash in {path}')
        seen.add(manifest['executable']['sha256'])
        ident, text = adapter_header(manifest, mask)
        target = ADAPTERS / manifest['build_id'] / 'adapter.generated.hpp'
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(text, encoding='utf-8', newline='\n')
        entries[image_format].append((manifest['build_id'], f'&adapters::{ident}'))
        print(f'{manifest["build_id"]}: features {mask}')
    write_index('build_adapters.generated.hpp', 'Every supported executable, by exact SHA-256.', entries['pe'])
    write_index('build_adapters_linux.generated.hpp', 'Every supported Linux executable, by exact SHA-256.',
                entries['elf'])
    (ADAPTERS / 'feature_spans.generated.hpp').write_text(feature_spans_header(loaded), encoding='utf-8', newline='\n')


if __name__ == '__main__':
    main()
