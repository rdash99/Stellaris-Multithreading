#include "build_adapter.hpp"
#include "build_guard.hpp"
#include "smt_api.hpp"
#include <algorithm>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <mutex>
#include <string>
#include <sys/mman.h>
#include <thread>
#include <utility>
#include <vector>

extern "C" void run_ship_update_window(std::int64_t count, void* frame, const void* window);
asm(R"(
.intel_syntax noprefix
.text
.globl run_ship_update_window
.type run_ship_update_window, @function
run_ship_update_window:
    push rbx
    push rbp
    push r12
    push r13
    push r14
    push r15
    sub rsp, 8
    mov rbx, rdi
    mov rbp, rsi
    call rdx
    add rsp, 8
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbp
    pop rbx
    ret
.size run_ship_update_window, .-run_ship_update_window
.att_syntax prefix
)");

namespace {
void check(bool ok, const char* message) {
    if (!ok) {
        std::fprintf(stderr, "FAIL: %s\n", message);
        std::exit(1);
    }
}

void pass(const char* message) { std::printf("PASS: %s\n", message); }

template <typename T> T read_value(FILE* input, const char* what) {
    T value{};
    check(std::fread(&value, sizeof value, 1, input) == 1, what);
    return value;
}

struct EngineRoutine {
    std::uint64_t rva = 0;
    std::string sha256;
    std::vector<unsigned char> code;
};
struct EngineFacts {
    std::uint64_t range_window, range_window_end, task_window, task_window_end, partition_table, pool, group_counts,
        normal_group, ship_range_body, on_main_thread, timer_now, elapsed, game_app;
};
struct ReviewedPatch {
    std::uint64_t site = 0;
    std::uint32_t length = 0;
    std::uint8_t original[16]{}, patched[16]{};
};
struct Fixture {
    EngineRoutine ship_update, range_constructor, normal_context, default_pool, group_count, pack_range, task_body;
    EngineFacts facts{};
    std::int32_t partition_table[5]{};
    ReviewedPatch patch;
};

EngineRoutine read_routine(FILE* input) {
    EngineRoutine routine;
    routine.rva = read_value<std::uint64_t>(input, "routine rva");
    const auto size = read_value<std::uint32_t>(input, "routine size");
    check(size > 0 && size < 0x4000, "routine size is plausible");
    char digest[64];
    check(std::fread(digest, 1, sizeof digest, input) == sizeof digest, "routine digest");
    routine.sha256.assign(digest, sizeof digest);
    routine.code.resize(size);
    check(std::fread(routine.code.data(), 1, size, input) == size, "routine bytes");
    return routine;
}

Fixture read_fixture(const char* path) {
    FILE* input = std::fopen(path, "rb");
    check(input, "open the private fleet grain fixture");
    char magic[8];
    check(std::fread(magic, 1, 8, input) == 8 && !std::memcmp(magic, "SMTFPG01", 8), "fixture header");
    Fixture fixture;
    for (EngineRoutine* routine : {&fixture.ship_update, &fixture.range_constructor, &fixture.normal_context,
                                   &fixture.default_pool, &fixture.group_count, &fixture.pack_range, &fixture.task_body})
        *routine = read_routine(input);
    fixture.facts = read_value<EngineFacts>(input, "engine facts");
    check(std::fread(fixture.partition_table, sizeof fixture.partition_table, 1, input) == 1, "partition table");
    fixture.patch.site = read_value<std::uint64_t>(input, "patch site");
    fixture.patch.length = read_value<std::uint32_t>(input, "patch length");
    check(fixture.patch.length > 0 && fixture.patch.length <= 16, "patch length is plausible");
    check(std::fread(fixture.patch.original, 1, 16, input) == 16 && std::fread(fixture.patch.patched, 1, 16, input) == 16,
          "patch bytes");
    check(std::fgetc(input) == EOF, "no trailing fixture data");
    std::fclose(input);
    return fixture;
}

constexpr std::uint64_t text_begin = 0x800000, text_end = 0x3829661, image_span = 0x5610000;

class FakeImage {
public:
    FakeImage() {
        void* mapped = mmap(nullptr, image_span, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE, -1, 0);
        check(mapped != MAP_FAILED, "map the fake image");
        base_ = static_cast<unsigned char*>(mapped);
    }
    ~FakeImage() { munmap(base_, image_span); }
    FakeImage(const FakeImage&) = delete;
    FakeImage& operator=(const FakeImage&) = delete;

    unsigned char* at(std::uint64_t rva) const { return base_ + rva; }
    template <typename T> T& value(std::uint64_t rva) const { return *reinterpret_cast<T*>(base_ + rva); }

    void place(std::uint64_t rva, const void* bytes, std::size_t size) {
        check(rva >= text_begin && rva + size <= text_end, "placement inside the text");
        for (const auto& [start, length] : placed_)
            check(rva + size <= start || start + length <= rva, "placements do not overlap");
        placed_.push_back({rva, size});
        std::memcpy(base_ + rva, bytes, size);
    }

    void place(const EngineRoutine& routine) { place(routine.rva, routine.code.data(), routine.code.size()); }

    template <typename Function> void stand_in(std::uint64_t rva, Function* function) {
        const void* target = reinterpret_cast<const void*>(function);
        unsigned char code[12] = {0x48, 0xb8};
        std::memcpy(code + 2, &target, 8);
        code[10] = 0xff;
        code[11] = 0xe0;
        place(rva, code, sizeof code);
    }

    void executable(bool on) const {
        check(mprotect(base_ + text_begin, text_end - text_begin, on ? PROT_READ | PROT_EXEC : PROT_READ | PROT_WRITE) == 0,
              "protect the fake text");
    }

    void write_code(std::uint64_t rva, const std::uint8_t* bytes, std::size_t size) const {
        executable(false);
        std::memcpy(base_ + rva, bytes, size);
        executable(true);
    }

private:
    unsigned char* base_ = nullptr;
    std::vector<std::pair<std::uint64_t, std::size_t>> placed_;
};

struct ShipRange {
    void* pool;
    std::int32_t group, begin, end, tasks, chunk, partition;
};
static_assert(sizeof(ShipRange) == 32);
struct ShipTask {
    std::int32_t next, unused;
    ShipRange range;
    void* body;
};
static_assert(sizeof(ShipTask) == 48);

struct ClaimedRange { std::int32_t begin, end; };
std::mutex claims_lock;
std::vector<ClaimedRange> claims;
void* expected_body = nullptr;
int misuse = 0;
thread_local bool main_thread = false;

void stand_in_ship_range_body(void* body, std::int32_t begin, std::int32_t end) {
    const std::lock_guard guard(claims_lock);
    if (body != expected_body) ++misuse;
    claims.push_back({begin, end});
}
bool stand_in_on_main_thread() { return main_thread; }
std::uint64_t stand_in_timer_now() { return 5; }
double stand_in_elapsed(std::uint64_t, std::uint64_t) { return 0; }

alignas(16) unsigned char frame[0x500];
constexpr std::size_t frame_pointer = 0x480, range_slot = frame_pointer - 0x70, task_slot = frame_pointer - 0xc8,
                      body_slot = frame_pointer - 0x98;

struct EngineLoop {
    const FakeImage& image;
    const EngineFacts& facts;
    const EngineRoutine& task_body;
    unsigned char* pool;

    ShipTask prepare(std::int32_t count, std::int32_t workers) const {
        std::memset(frame, 0xcd, sizeof frame);
        const std::uint64_t group = facts.normal_group == 0 ? 2 : facts.normal_group == 1 ? 1 : 0;
        std::memcpy(pool + group * 0x300 + facts.group_counts, &workers, sizeof workers);
        run_ship_update_window(count, frame + frame_pointer, image.at(facts.range_window));
        run_ship_update_window(count, frame + frame_pointer, image.at(facts.task_window));
        ShipTask task;
        std::memcpy(&task, frame + task_slot, sizeof task);
        check(!std::memcmp(&task.range, frame + range_slot, sizeof task.range), "the task carries a copy of the range");
        return task;
    }

    std::vector<ClaimedRange> run(ShipTask& task, int threads) const {
        claims.clear();
        expected_body = frame + body_slot;
        const auto claim = reinterpret_cast<void (*)(ShipTask**)>(image.at(task_body.rva));
        const auto worker = [&](bool is_main) {
            main_thread = is_main;
            ShipTask* shared = &task;
            claim(&shared);
        };
        std::vector<std::thread> pool_threads;
        for (int i = 1; i < threads; ++i) pool_threads.emplace_back(worker, false);
        worker(true);
        for (std::thread& thread : pool_threads) thread.join();
        std::sort(claims.begin(), claims.end(), [](ClaimedRange a, ClaimedRange b) { return a.begin < b.begin; });
        return claims;
    }
};

std::int32_t third_of_share(std::int32_t count, std::int32_t tasks) { return std::max(1, count / tasks / 3); }
std::int32_t one_item(std::int32_t, std::int32_t) { return 1; }

constexpr std::int32_t counts[] = {0, 1, 2, 3, 5, 24, 47, 48, 49, 95, 96, 97, 500, 2047, 16384, 1000003};
constexpr std::int32_t worker_counts[] = {0, 1, 3, 7, 15, 31, 63, 127};

bool chunks_are(const EngineLoop& loop, std::int32_t (*expected)(std::int32_t, std::int32_t)) {
    for (std::int32_t count : counts)
        for (std::int32_t workers : worker_counts) {
            const ShipTask task = loop.prepare(count, workers);
            const std::int32_t tasks = workers + 1;
            check(task.next == 0 && task.range.pool == loop.pool && task.range.begin == 0 && task.range.end == count &&
                  task.range.tasks == tasks && task.body == frame + body_slot,
                  "the pool, bounds, task count and body are the engine's own");
            if (task.range.chunk != expected(count, tasks)) return false;
        }
    return true;
}

void every_ship_runs_once(const EngineLoop& loop, std::int32_t (*expected)(std::int32_t, std::int32_t)) {
    for (std::int32_t count : {0, 1, 5, 97, 500, 2047})
        for (std::int32_t workers : {0, 3, 15}) {
            ShipTask task = loop.prepare(count, workers);
            const std::int32_t chunk = expected(count, workers + 1);
            std::int32_t next = 0;
            for (const ClaimedRange& claimed : loop.run(task, std::min(workers + 1, 8))) {
                check(claimed.begin == next && claimed.end == std::min(next + chunk, count),
                      "the claimed ranges follow each other, one chunk long");
                next = claimed.end;
            }
            check(next == count, "every ship is claimed exactly once");
        }
    check(misuse == 0, "the ship range body gets its SysV arguments");
}
}

int main(int argc, char** argv) {
    if (argc != 3) return 2;
    const Fixture fixture = read_fixture(argv[2]);
    const ReviewedPatch& patch = fixture.patch;
    const smt::BuildAdapter* build = smt::find_build_id(argv[1]);
    check(build, "the named build is a supported Linux build");
    if (build->features & smt::fleet_parallel_grain) {
        const smt::CodePatch* offered = nullptr;
        for (std::size_t i = 0; i < build->code_patch_count; ++i)
            if (build->code_patches[i].feature == smt::fleet_parallel_grain) {
                check(!offered, "the adapter holds one fleet_parallel_grain patch");
                offered = &build->code_patches[i];
            }
        check(offered && offered->site == patch.site && offered->length == patch.length &&
              offered->routine.rva == fixture.ship_update.rva && offered->routine.size == fixture.ship_update.code.size() &&
              fixture.ship_update.sha256 == offered->routine.sha256 &&
              !std::memcmp(offered->original, patch.original, patch.length) &&
              !std::memcmp(offered->patched, patch.patched, patch.length), "the adapter holds the fixture's patch");
        check(build->multiplayer.routine.size, "the build has the multiplayer guard the feature needs");
        pass("the build's adapter holds the fixture's patch and a multiplayer guard");
    } else {
        std::printf("NOTE: the build's adapter does not offer fleet_parallel_grain yet\n");
    }

    FakeImage image;
    const EngineFacts& facts = fixture.facts;
    for (const EngineRoutine* routine : {&fixture.ship_update, &fixture.range_constructor, &fixture.normal_context,
                                         &fixture.default_pool, &fixture.group_count, &fixture.pack_range, &fixture.task_body})
        image.place(*routine);
    image.stand_in(facts.ship_range_body, &stand_in_ship_range_body);
    image.stand_in(facts.on_main_thread, &stand_in_on_main_thread);
    image.stand_in(facts.timer_now, &stand_in_timer_now);
    image.stand_in(facts.elapsed, &stand_in_elapsed);
    std::memcpy(image.at(facts.partition_table), fixture.partition_table, sizeof fixture.partition_table);
    std::vector<unsigned char> pool(0x1000);
    image.value<unsigned char*>(facts.pool) = pool.data();
    image.value<void*>(facts.game_app) = nullptr;
    image.executable(true);
    for (const EngineRoutine* routine : {&fixture.ship_update, &fixture.range_constructor, &fixture.normal_context,
                                         &fixture.default_pool, &fixture.group_count, &fixture.pack_range, &fixture.task_body})
        check(smt::expected_code(image.at(routine->rva), routine->code.size(), routine->sha256.c_str()),
              "each engine routine at its RVA holds its reviewed bytes");
    pass("UpdateShipParallel, the range constructor and the task body hold their reviewed bytes at their RVAs");

    const std::uint8_t ret = 0xc3;
    check(patch.site >= facts.range_window && patch.site + patch.length <= facts.range_window_end,
          "the patch lies in the window that builds the range");
    image.write_code(facts.range_window_end, &ret, 1);
    image.write_code(facts.task_window_end, &ret, 1);
    const EngineLoop loop{image, facts, fixture.task_body, pool.data()};
    const auto write_patch = [&](const std::uint8_t* bytes) { image.write_code(patch.site, bytes, patch.length); };

    check(!std::memcmp(image.at(patch.site), patch.original, patch.length), "the site holds its original bytes");
    check(chunks_are(loop, &third_of_share), "original: the chunk is max(1, ships / tasks / 3)");
    every_ship_runs_once(loop, &third_of_share);
    pass("original: the engine's task body claims max(1, ships / tasks / 3) ships at a time");
    write_patch(patch.patched);
    check(chunks_are(loop, &one_item), "patched: the chunk is one ship");
    every_ship_runs_once(loop, &one_item);
    pass("patched: the engine's task body claims one ship at a time, every ship once, everything else unchanged");

    int caught = 0;
    const std::uint8_t wrong_partitions[] = {0, 1, 2, 4};
    for (std::uint8_t partition : wrong_partitions) {
        std::uint8_t wrong[16];
        std::memcpy(wrong, patch.patched, sizeof wrong);
        wrong[1] = partition;
        write_patch(wrong);
        caught += !chunks_are(loop, &one_item);
    }
    check(caught == static_cast<int>(std::size(wrong_partitions)), "every other partition is caught");
    write_patch(patch.original);
    check(chunks_are(loop, &third_of_share), "restored: the engine's chunk again");
    const std::size_t ends[] = {facts.range_window_end, facts.task_window_end};
    for (std::uint64_t end : ends) image.write_code(end, fixture.ship_update.code.data() + (end - fixture.ship_update.rva), 1);
    check(smt::expected_code(image.at(fixture.ship_update.rva), fixture.ship_update.code.size(), fixture.ship_update.sha256.c_str()),
          "restored: the reviewed bytes again");
    pass("restored: the reviewed bytes and the engine's chunk again");
    std::printf("PASS: %zu ship counts by %zu worker counts; %d of %zu wrong partitions caught\n", std::size(counts),
                std::size(worker_counts), caught, std::size(wrong_partitions));
    return 0;
}
