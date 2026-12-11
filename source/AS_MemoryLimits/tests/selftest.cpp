// AS_MemoryLimits selftest — the plugin's own matcher, INI reader and writer without the game.
//   as_memory_limits_selftest                 synthetic checks
//   as_memory_limits_selftest <exe>...        + audit of real builds: the EXE is mapped as an image, not run;
//                                             exit code 1 if any limit is not found in any of them
#include "../MemoryLimits.hpp"
#include <windows.h>
#include <cassert>
#include <cstdio>
#include <cstring>
#include <fstream>
#include <vector>

using namespace memory_limits;

namespace {
template <class F>
bool throws(F fn) {
    try { fn(); } catch (const std::exception&) { return true; }
    return false;
}

// Bytes of a signature with its wildcards and hole filled by `fill`.
std::vector<std::uint8_t> bytes_of(const scan::pattern_view& sig, std::uint8_t fill) {
    std::vector<std::uint8_t> out(sig.value.size());
    for (std::size_t i = 0; i < out.size(); ++i) out[i] = sig.mask[i] ? sig.value[i] : fill;
    return out;
}

std::vector<scan::view> text_of(const std::vector<std::uint8_t>& memory) {
    return {{std::span{memory}, 0x140001000, true}, {std::span{memory}, 0x150001000, false}};
}

void synthetic() {
    assert(parse_mb(L" 64 \r\n", 32) == 64);
    assert(throws([] { parse_mb(L"16", 32); }) && throws([] { parse_mb(L"1025", 1); }) && throws([] { parse_mb(L"6x", 1); }) &&
           throws([] { parse_mb(L"", 1); }));

    // One hit — found with the imm offset; none, two, or a changed imm — the reason, not an address.
    const auto& game = sites[0];
    std::vector<std::uint8_t> memory(256, 0xCC);
    const auto sig = bytes_of(game.sig, 0x11);
    std::memcpy(memory.data() + 40, sig.data(), sig.size());
    auto at = locate(text_of(memory), game);
    assert(at && at->site == 0x140001000 + 40);
    assert(!locate(text_of(memory), sites[1]));                   // World differs by one register byte
    std::memcpy(memory.data() + 120, sig.data(), sig.size());
    assert(!locate(text_of(memory), game) && locate(text_of(memory), game).error().find("ambiguous") != std::string::npos);
    std::memset(memory.data() + 120, 0xCC, sig.size());
    memory[40 + game.imm + 3] = 0x04;                             // already 64 MiB: someone patched it
    assert(!locate(text_of(memory), game));
    std::vector<std::uint8_t> data_only(memory);                  // a hit outside code does not count
    std::memcpy(data_only.data() + 40, sig.data(), sig.size());
    assert(!locate({{std::span{data_only}, 0x150001000, false}}, game));

    // DefinesKB: the hole is the rip displacement of the pool global.
    const auto& defines = sites[defines_site];
    auto dbytes = bytes_of(defines.sig, 0);
    const std::int32_t disp = 0x1000;
    std::memcpy(dbytes.data() + 29, &disp, 4);
    std::vector<std::uint8_t> code(128, 0x90);
    std::memcpy(code.data() + 8, dbytes.data(), dbytes.size());
    at = locate(text_of(code), defines);
    assert(at && at->value == disp && defines_pool(*at) == 0x140001000 + 8 + 33 + disp);

    // EngineMB: the site, then the factory it calls stores the engine global; a factory without that store is a miss.
    const auto& engine = sites[engine_site];
    std::vector<std::uint8_t> flow(512, 0xCC);
    const std::uint8_t call_site[] = {0xC7, 0x44, 0x24, 0x20, 0x00, 0x00, 0x80, 0x00, 0x4D, 0x8B, 0x45, 0x00, // mov r8,[r13]
                                      0xE8, 200 - 33, 0x00, 0x00, 0x00};                                     // call +200
    std::memcpy(flow.data() + 16, call_site, sizeof call_site);
    const std::uint8_t store[] = {0x48, 0x89, 0x35, 0x00, 0x20, 0x00, 0x00, 0x48, 0x8B, 0xC6}; // mov [rip+2000h],rsi; mov rax,rsi
    std::memcpy(flow.data() + 264, store, sizeof store);
    at = locate(text_of(flow), engine);
    assert(at && at->site == 0x140001000 + 16);
    const auto global = engine_global(text_of(flow), *at);
    assert(global && *global == 0x140001000 + 264 + 7 + 0x2000);
    flow[264] = 0xCC;
    assert(!engine_global(text_of(flow), *at));
    flow[16 + engine.imm + 2] = 0x00;                             // 0x800000 -> 0x2000000: not the vanilla 8 MiB
    flow[16 + engine.imm + 3] = 0x02;
    assert(!locate(text_of(flow), engine));
    // InitScriptMB written as 8 MiB reads `C7 44 24 20 00 00 80 00 4D 8B CE` (mov r9): not an EngineMB site (found live).
    auto init = bytes_of(sites[4].sig, 0x11);
    init[sites[4].imm + 2] = 0x80;
    std::vector<std::uint8_t> patched(128, 0xCC);
    std::memcpy(patched.data() + 8, init.data(), init.size());
    assert(!locate(text_of(patched), engine));

    // The write touches only four bytes and returns the page protection, also across a page boundary.
    SYSTEM_INFO system{};
    GetSystemInfo(&system);
    auto* pages = static_cast<std::uint8_t*>(VirtualAlloc(nullptr, 2 * system.dwPageSize, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE));
    std::memset(pages, 0xCC, 2 * system.dwPageSize);
    DWORD old{};
    VirtualProtect(pages, 2 * system.dwPageSize, PAGE_EXECUTE_READ, &old);
    auto* edge = pages + system.dwPageSize - 2;
    assert(write_imm(reinterpret_cast<std::uintptr_t>(edge), 0x04000000));
    std::uint32_t value{};
    std::memcpy(&value, edge, 4);
    assert(value == 0x04000000 && edge[-1] == 0xCC && edge[4] == 0xCC);
    MEMORY_BASIC_INFORMATION info{};
    VirtualQuery(pages + system.dwPageSize, &info, sizeof(info));
    assert(info.Protect == PAGE_EXECUTE_READ);
    VirtualFree(pages, 0, MEM_RELEASE);

    // INI: a missing key takes the default, a bad one is that key's error.
    wchar_t dir[MAX_PATH]{};
    GetTempPathW(MAX_PATH, dir);
    const auto ini = std::filesystem::path(dir) / L"as_memory_limits_selftest.ini";
    std::filesystem::remove(ini);
    assert(create_default_ini(ini) && !create_default_ini(ini));
    assert(*read_limit(ini, sites[0]) == 64 && *read_limit(ini, sites[defines_site]) == 64 && *read_limit(ini, sites[engine_site]) == 32);
    std::ofstream(ini) << "[MemoryLimits]\r\nGameMB = 128\r\nWorldMB = abc\r\nEngineMB = 48\r\n";
    assert(*read_limit(ini, sites[0]) == 128 && !read_limit(ini, sites[1]) && *read_limit(ini, sites[2]) == 64);
    assert(*read_limit(ini, sites[engine_site]) == 48);
    std::ofstream(ini) << "[MemoryLimits]\r\nEngineMB = 4\r\n";
    assert(!read_limit(ini, sites[engine_site]));                 // below the vanilla 8 MiB
    std::filesystem::remove(ini);
}

// Every limit in a real build: where it is and (DefinesKB, EngineMB) that its global lands in a data section.
bool audit(const wchar_t* path) {
    const auto module = LoadLibraryExW(path, nullptr, LOAD_LIBRARY_AS_IMAGE_RESOURCE);
    if (!module) {
        std::printf("%ls: cannot map (%lu)\n", path, GetLastError());
        return false;
    }
    auto* base = reinterpret_cast<void*>(reinterpret_cast<std::uintptr_t>(module) & ~std::uintptr_t{3});
    const auto image = scan::sections_of(base);
    bool all = true;
    std::printf("%ls\n", path);
    for (std::size_t i = 0; i < sites.size(); ++i) {
        const auto at = locate(image, sites[i]);
        if (!at) {
            std::printf("  %-13s MISS %s\n", key_name(sites[i]).c_str(), at.error().c_str());
            all = false;
            continue;
        }
        const auto rva = at->site + sites[i].imm - reinterpret_cast<std::uintptr_t>(base);
        std::printf("  %-13s %#llx", key_name(sites[i]).c_str(), static_cast<unsigned long long>(rva));
        if (i == defines_site) {
            const auto pool = defines_pool(*at);
            bool in_data = false;
            for (const auto& section : image) in_data |= !section.exec && section.contains(pool);
            std::printf("  pool %#llx %s", static_cast<unsigned long long>(pool - reinterpret_cast<std::uintptr_t>(base)),
                        in_data ? "data" : "OUTSIDE DATA");
            all &= in_data;
        }
        if (i == engine_site) {
            const auto global = engine_global(image, *at);
            bool in_data = false;
            if (global)
                for (const auto& section : image) in_data |= !section.exec && section.contains(*global);
            if (global)
                std::printf("  engine %#llx %s", static_cast<unsigned long long>(*global - reinterpret_cast<std::uintptr_t>(base)),
                            in_data ? "data" : "OUTSIDE DATA");
            else
                std::printf("  engine MISS %s", global.error().c_str());
            all &= in_data;
        }
        std::printf("\n");
    }
    FreeLibrary(module);
    return all;
}
} // namespace

int wmain(int argc, wchar_t** argv) {
    synthetic();
    std::printf("synthetic: ok\n");
    bool all = true;
    for (int i = 1; i < argc; ++i) all &= audit(argv[i]);
    return all ? 0 : 1;
}
