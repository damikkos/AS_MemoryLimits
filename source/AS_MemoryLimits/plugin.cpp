#include "graft/engine.hpp"
#include "graft/events.hpp"
#include "graft/native.hpp"
#include "MemoryLimits.hpp"
#include <windows.h>
#include <format>
#include <stdexcept>

GRAFT_PLUGIN("AS_MemoryLimits", 5);

namespace {
using namespace memory_limits;

void log(const std::string& line) { graft::log("[AS_MemoryLimits] " + line); }

std::filesystem::path ini_path() {
    HMODULE self{};
    if (!GetModuleHandleExW(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
                            reinterpret_cast<LPCWSTR>(&graft_plugin_name_), &self))
        throw std::runtime_error("cannot resolve plugin module");
    wchar_t path[32768]{};
    const auto length = GetModuleFileNameW(self, path, 32768);
    if (!length || length >= 32768) throw std::runtime_error("cannot resolve plugin path");
    return std::filesystem::path(path).parent_path() / L"MemoryLimits.ini";
}

// The engine table is created once, by the WinEngine constructor: patching its size after that changes nothing.
std::expected<void, std::string> engine_not_created(const std::vector<scan::view>& image, const scan::found& at) {
    const auto global = engine_global(image, at);
    if (!global) return std::unexpected(global.error());
    if (!scan::readable(reinterpret_cast<const void*>(*global), sizeof(void*)))
        return std::unexpected("WinEngine global is not readable");
    if (*reinterpret_cast<void* const*>(*global))
        return std::unexpected("the engine already exists (its table is created) - needs graft hid.dll 0.6.1+, "
                               "which loads plugins before the exe entry");
    return {};
}

// Each limit stands alone: a missing signature or a bad INI value skips that limit with the reason, never the rest.
void apply() {
    try {
        const auto ini = ini_path();
        if (create_default_ini(ini)) log("created MemoryLimits.ini next to plugin DLL");
        const auto base = reinterpret_cast<std::uintptr_t>(GetModuleHandleW(nullptr));
        const auto& image = scan::image();
        // Every site is found before any is written: a written size may look like another site's vanilla bytes.
        std::array<std::expected<scan::found, std::string>, sites.size()> where;
        for (std::size_t i = 0; i < sites.size(); ++i) where[i] = locate(image, sites[i]);
        std::size_t applied = 0;
        for (std::size_t i = 0; i < sites.size(); ++i) {
            const auto& site = sites[i];
            const auto name = key_name(site);
            const auto limit = read_limit(ini, site);
            if (!limit) { log(std::format("{} not applied: {}", name, limit.error())); continue; }
            const auto& at = where[i];
            if (!at) { log(std::format("{} not applied: {}", name, at.error())); continue; }
            if (i == engine_site) {
                if (const auto early = engine_not_created(image, *at); !early) {
                    log(std::format("{} not applied: {}", name, early.error()));
                    continue;
                }
            }
            if (*limit != site.vanilla) {
                if (const auto written = write_imm(at->site + site.imm, *limit * site.unit); !written) {
                    log(std::format("{} not applied: {}", name, written.error()));
                    continue;
                }
            }
            ++applied;
            std::string note;
            if (i == defines_site) {
                const auto pool = defines_pool(*at);
                if (scan::readable(reinterpret_cast<const void*>(pool), sizeof(void*)) && *reinterpret_cast<void* const*>(pool))
                    note = " (buffer already created; the new size applies when the engine re-creates it)";
            }
            log(std::format("{}: {} -> {} {}, RVA {:#x}{}", name, site.vanilla, *limit, site.unit == KiB ? "KiB" : "MiB",
                            at->site + site.imm - base, note));
        }
        log(std::format("{} of {} limits applied; EXE on disk unchanged", applied, sites.size()));
    } catch (const std::exception& error) {
        log(std::string("FAILED: ") + error.what());
    }
}
graft::on<graft::loaded> applied{&apply};
} // namespace
