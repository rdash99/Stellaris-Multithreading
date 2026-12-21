#include "build_guard.hpp"
#include "call_redirect.hpp"
#include "code_patch.hpp"
#include "hook_test_support.hpp"
#include "platform/linux/code_write.hpp"
#include "platform/linux/proc_maps.hpp"
#include <algorithm>
#include <atomic>
#include <chrono>
#include <thread>
#include <vector>

using smt::test::distance_between;
using smt::test::expect;
using namespace std::chrono_literals;

namespace {
constexpr std::size_t page = 0x1000;
constexpr int read_execute = PROT_READ | PROT_EXEC;
constexpr std::uintptr_t two_gigabytes = 0x80000000;
constexpr std::uint32_t handler_slot = 0x128;

constexpr std::size_t virtual_caller = 0x000;
constexpr std::size_t virtual_site = virtual_caller + 7;
constexpr std::size_t direct_caller = 0x040;
constexpr std::size_t direct_site = direct_caller + 4;
constexpr std::size_t second_direct_caller = 0x080;
constexpr std::size_t second_direct_site = second_direct_caller + 4;
constexpr std::size_t direct_callee = 0x0C0;
constexpr std::size_t spinning_caller = 0x100;

struct SixIntegersAndTwoFloats {
    long integers[6];
    double floats[2];
    const void* return_address;
    bool operator==(const SixIntegersAndTwoFloats&) const = default;
};
SixIntegersAndTwoFloats seen;
int engine_calls = 0, redirected_calls = 0;

extern "C" __attribute__((noinline)) long engine_handler(void* object, long b, long c, long d, long e, long f, double x, double y) {
    ++engine_calls;
    seen = {{reinterpret_cast<long>(object), b, c, d, e, f}, {x, y}, __builtin_return_address(0)};
    return 1000 + b;
}

extern "C" __attribute__((noinline)) long redirected_handler(void* object, long b, long c, long d, long e, long f, double x, double y) {
    ++redirected_calls;
    seen = {{reinterpret_cast<long>(object), b, c, d, e, f}, {x, y}, __builtin_return_address(0)};
    return 2000 + b;
}

using Handler = long (*)(void*, long, long, long, long, long, double, double);

const void* address_of(Handler handler) { return reinterpret_cast<const void*>(handler); }

void put_direct_call(unsigned char* code, std::size_t site, std::size_t callee) {
    const auto displacement = static_cast<std::int32_t>(static_cast<std::int64_t>(callee) - static_cast<std::int64_t>(site + 5));
    code[site] = 0xE8;
    std::memcpy(code + site + 1, &displacement, sizeof displacement);
}

struct CallingCode {
    unsigned char* code;

    CallingCode() {
        const auto anchor = reinterpret_cast<std::uintptr_t>(&engine_handler);
        code = static_cast<unsigned char*>(smt::test::map_far_from(anchor, page, 4 * two_gigabytes));
        if (!code) std::abort();
        std::memset(code, 0xCC, page);
        const unsigned char through_vtable[] = {0x48, 0x83, 0xEC, 0x08, 0x48, 0x8B, 0x07, 0xFF, 0x90, 0, 0, 0, 0,
                                                0x48, 0x83, 0xC4, 0x08, 0xC3};
        std::memcpy(code + virtual_caller, through_vtable, sizeof through_vtable);
        std::memcpy(code + virtual_site + 2, &handler_slot, sizeof handler_slot);
        const unsigned char aligned_call[] = {0x48, 0x83, 0xEC, 0x08, 0, 0, 0, 0, 0, 0x48, 0x83, 0xC4, 0x08, 0xC3};
        for (std::size_t caller : {direct_caller, second_direct_caller}) {
            std::memcpy(code + caller, aligned_call, sizeof aligned_call);
            put_direct_call(code, caller + 4, direct_callee);
        }
        const unsigned char jump_through_next_quadword[] = {0xFF, 0x25, 0, 0, 0, 0};
        const auto engine = reinterpret_cast<std::uintptr_t>(&engine_handler);
        std::memcpy(code + direct_callee, jump_through_next_quadword, sizeof jump_through_next_quadword);
        std::memcpy(code + direct_callee + sizeof jump_through_next_quadword, &engine, sizeof engine);
        std::memset(code + spinning_caller, 0x90, 8);
        mprotect(code, page, read_execute);
    }
    ~CallingCode() { munmap(code, page); }
    Handler entry(std::size_t offset) const {
        return reinterpret_cast<Handler>(reinterpret_cast<std::uintptr_t>(code + offset));
    }
};

struct FakeObject {
    const void** vtable;
    const void* slots[handler_slot / sizeof(void*) + 1]{};
    FakeObject() : vtable(slots) { slots[handler_slot / sizeof(void*)] = address_of(&engine_handler); }
};

SixIntegersAndTwoFloats expected_arguments(const void* object, const unsigned char* return_address) {
    return {{reinterpret_cast<long>(object), 2, 3, 4, 5, 6}, {1.5, -2.5}, return_address};
}

long run(const CallingCode& calling, std::size_t caller, void* object) {
    return calling.entry(caller)(object, 2, 3, 4, 5, 6, 1.5, -2.5);
}

const unsigned char* relay_of(const smt::CallRedirect& redirect) {
    std::int32_t displacement;
    std::memcpy(&displacement, redirect.patched + 1, sizeof displacement);
    return redirect.site + 5 + displacement;
}

void virtual_calls_are_redirected_and_restored() {
    CallingCode calling;
    FakeObject object;
    unsigned char* const site = calling.code + virtual_site;
    const std::vector<unsigned char> reviewed(calling.code, calling.code + page);
    expect(smt::is_indirect_call(site, handler_slot), "the reviewed indirect call is recognised");
    expect(!smt::is_indirect_call(site, handler_slot + 8), "another slot is not");
    expect(run(calling, virtual_caller, &object) == 1002 && engine_calls == 1, "the engine's handler runs first");

    smt::CallRedirect redirect;
    const smt::CallSiteTarget wrong_slot{site, handler_slot + 8, address_of(&redirected_handler)};
    expect(!smt::prepare_call_redirects(&wrong_slot, 1, &redirect), "a site calling another slot is refused");
    const smt::CallSiteTarget no_function{site, handler_slot, nullptr};
    expect(!smt::prepare_call_redirects(&no_function, 1, &redirect), "a redirect to nothing is refused");
    const smt::CallSiteTarget target{site, handler_slot, address_of(&redirected_handler)};
    expect(!smt::prepare_call_redirects(&target, 0, &redirect), "an empty set is refused");
    expect(smt::prepare_call_redirects(&target, 1, &redirect), "the relay is placed");
    expect(std::equal(reviewed.begin(), reviewed.end(), calling.code), "preparing changes nothing in the caller");
    const unsigned char* const relay = relay_of(redirect);
    expect(redirect.length == 6 && redirect.patched[0] == 0xE8 && redirect.patched[5] == 0x90, "the site becomes a near call and a nop");
    expect(distance_between(reinterpret_cast<std::uintptr_t>(relay), reinterpret_cast<std::uintptr_t>(site)) < two_gigabytes,
           "the relay is within 2 GB of the site");
    expect(distance_between(reinterpret_cast<std::uintptr_t>(address_of(&redirected_handler)), reinterpret_cast<std::uintptr_t>(site)) >
               two_gigabytes,
           "the function itself is not");
    expect(smt::test::protection_of(relay) == read_execute, "the relay page is executable and not writable");

    expect(smt::apply_call_redirects(&redirect, 1), "the redirect is written");
    expect(smt::test::protection_of(site) == read_execute, "page protections unchanged after writing");
    expect(run(calling, virtual_caller, &object) == 2002 && redirected_calls == 1 && engine_calls == 1, "the function runs instead");
    expect(seen == expected_arguments(&object, site + 5), "with the call's own registers and a return address inside the caller");
    expect(smt::our_ranges_in(site, 6) == 1, "the site is recorded as ours");
    expect(smt::apply_call_redirects(&redirect, 1, true), "the redirect is removed");
    expect(std::equal(reviewed.begin(), reviewed.end(), calling.code), "every byte is back");
    expect(smt::test::protection_of(site) == read_execute, "page protections unchanged after the restore");
    expect(run(calling, virtual_caller, &object) == 1002, "the engine's handler runs again");
    expect(smt::test::protection_of(relay) == read_execute, "the relay outlives the restore");
}

void direct_calls_are_redirected_together() {
    CallingCode calling;
    engine_calls = redirected_calls = 0;
    int object = 0;
    unsigned char* const first = calling.code + direct_site;
    unsigned char* const second = calling.code + second_direct_site;
    const unsigned char* const callee = calling.code + direct_callee;
    expect(smt::is_direct_call(first, callee) && !smt::is_direct_call(first, callee + 1), "a direct call is known by its callee");
    expect(run(calling, direct_caller, &object) == 1002, "the callee runs first");
    const smt::DirectCallTarget targets[] = {{first, callee, address_of(&redirected_handler)},
                                             {second, callee, address_of(&redirected_handler)}};
    smt::DirectCallTarget wrong[] = {targets[0], targets[1]};
    wrong[1].callee = callee + 1;
    smt::CallRedirect redirects[2];
    expect(!smt::prepare_direct_call_redirects(wrong, 2, redirects), "a call to another routine is refused");
    expect(smt::prepare_direct_call_redirects(targets, 2, redirects), "two relays are placed");
    expect(redirects[0].length == 5 && relay_of(redirects[1]) - relay_of(redirects[0]) == 16, "both in one page, five bytes per site");

    const unsigned char foreign = 0x01, original = second[1];
    smt::platform::write_code(second + 1, &foreign, 1);
    expect(!smt::apply_call_redirects(redirects, 2), "a site changed since the preparation refuses the set");
    expect(smt::is_direct_call(first, callee), "and the first site was not written");
    smt::platform::write_code(second + 1, &original, 1);

    expect(smt::apply_call_redirects(redirects, 2), "both calls are redirected");
    expect(run(calling, direct_caller, &object) == 2002 && seen == expected_arguments(&object, first + 5), "the first call arrives intact");
    expect(run(calling, second_direct_caller, &object) == 2002 && seen == expected_arguments(&object, second + 5), "so does the second");
    expect(engine_calls == 1 && redirected_calls == 2, "the callee itself is bypassed");
    expect(smt::apply_call_redirects(redirects, 2, true), "both calls are put back");
    expect(run(calling, second_direct_caller, &object) == 1002, "the callee runs again");
}

void limits_are_enforced() {
    CallingCode calling;
    unsigned char* const site = calling.code + direct_site;
    const smt::DirectCallTarget target{site, calling.code + direct_callee, address_of(&redirected_handler)};
    const std::vector<smt::DirectCallTarget> too_many(257, target);
    std::vector<smt::CallRedirect> redirects(257);
    expect(!smt::prepare_direct_call_redirects(too_many.data(), 257, redirects.data()), "more sites than one relay page holds are refused");
    expect(!smt::apply_call_redirects(redirects.data(), 257), "and never written");
    expect(smt::prepare_direct_call_redirects(too_many.data(), 256, redirects.data()), "a full relay page is allowed");
    CallingCode far_away;
    const smt::DirectCallTarget apart[] = {
        target, {far_away.code + direct_site, far_away.code + direct_callee, address_of(&redirected_handler)}};
    expect(distance_between(reinterpret_cast<std::uintptr_t>(calling.code), reinterpret_cast<std::uintptr_t>(far_away.code)) > 2 * two_gigabytes,
           "two callers lie more than 4 GB apart");
    expect(!smt::prepare_direct_call_redirects(apart, 2, redirects.data()), "sites too far apart for one relay page are refused");
}

void code_pages_are_near_and_exclusive() {
    CallingCode calling;
    const auto target = reinterpret_cast<std::uintptr_t>(calling.code) + 0x123;
    std::vector<unsigned char*> pages;
    bool near = true, writable = true, distinct = true, below = true;
    for (int index = 0; index < 32; ++index) {
        unsigned char* placed = smt::allocate_code_page_near(target);
        if (!placed) { near = false; break; }
        const auto address = reinterpret_cast<std::uintptr_t>(placed);
        near &= distance_between(address, target) < two_gigabytes && distance_between(address + page, target) < two_gigabytes;
        below &= address < target;
        writable &= smt::test::protection_of(placed) == (PROT_READ | PROT_WRITE);
        distinct &= std::find(pages.begin(), pages.end(), placed) == pages.end();
        placed[0] = placed[page - 1] = 1;
        pages.push_back(placed);
    }
    expect(near, "32 code pages lie wholly within 2 GB of the target");
    expect(below, "the nearest free memory below the target is preferred");
    expect(writable, "each is readable and writable, not executable");
    expect(distinct, "no page is handed out twice");
    for (unsigned char* placed : pages) munmap(placed, page);

    constexpr std::uintptr_t low_target = 0x20000000;
    unsigned char* low = smt::allocate_code_page_near(low_target);
    expect(low && distance_between(reinterpret_cast<std::uintptr_t>(low), low_target) < two_gigabytes, "a low target is served too");
    if (low) munmap(low, page);
}

void a_thread_inside_a_site_blocks_the_redirect() {
    CallingCode calling;
    unsigned char* const site = calling.code + direct_site;
    const smt::DirectCallTarget target{site, calling.code + direct_callee, address_of(&redirected_handler)};
    smt::CallRedirect redirect;
    expect(smt::prepare_direct_call_redirects(&target, 1, &redirect), "a redirect is prepared");
    const unsigned char spin[] = {0xEB, 0xFE};
    unsigned char spinning_original[5], spinning_patched[5];
    std::memcpy(spinning_original, site, 5);
    std::memcpy(spinning_original + 2, spin, sizeof spin);
    std::memcpy(spinning_patched, redirect.patched, 5);
    smt::platform::write_code(site + 2, spin, sizeof spin);
    std::memcpy(redirect.original, spinning_original, 5);
    std::atomic<bool> running{false}, returned{false};
    std::thread runner([&] {
        running = true;
        reinterpret_cast<void (*)()>(reinterpret_cast<std::uintptr_t>(site + 2))();
        returned = true;
    });
    while (!running) std::this_thread::sleep_for(1ms);
    std::this_thread::sleep_for(20ms);
    const std::uint32_t conflicts = smt::code_patch_thread_conflicts();
    expect(!smt::apply_call_redirects(&redirect, 1), "a thread inside the site refuses the redirect");
    expect(smt::code_patch_thread_conflicts() > conflicts, "the conflict is counted");
    expect(std::memcmp(site, spinning_original, 5) == 0 && !returned, "nothing was written");
    const unsigned char leave[] = {0xC3, 0xCC};
    smt::platform::write_code(site + 2, leave, sizeof leave);
    runner.join();
    smt::platform::write_code(site + 2, spin, sizeof spin);
    expect(smt::apply_call_redirects(&redirect, 1) && std::memcmp(site, spinning_patched, 5) == 0,
           "once the thread has left the redirect is written");
    expect(smt::apply_call_redirects(&redirect, 1, true), "and removed");
}
}

int main() {
    virtual_calls_are_redirected_and_restored();
    direct_calls_are_redirected_together();
    limits_are_enforced();
    code_pages_are_near_and_exclusive();
    a_thread_inside_a_site_blocks_the_redirect();
    return smt::test::finish("call_redirect_test");
}
