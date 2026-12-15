#include "graft/native.hpp"
#include "graft/events.hpp"
#include "MemoryLimits.hpp"
#include <windows.h>
#include <psapi.h>
#include <format>
#include <stdexcept>

GRAFT_PLUGIN("AS_MemoryLimits", 4);

namespace {
void apply_memory_limits() {
    try {
        wchar_t path[32768]{};
        const auto length = GetModuleFileNameW(nullptr, path, 32768);
        if (!length || length >= 32768) throw std::runtime_error("cannot resolve server path");
        const std::filesystem::path exe(path);
        if (_wcsicmp(exe.filename().c_str(), L"DayZServer_x64.exe") != 0)
            throw std::runtime_error("only DayZServer_x64.exe is supported");

        HMODULE self{};
        if (!GetModuleHandleExW(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
                               reinterpret_cast<LPCWSTR>(&graft_plugin_name_), &self))
            throw std::runtime_error("cannot resolve plugin module");
        const auto dll_length = GetModuleFileNameW(self, path, 32768);
        if (!dll_length || dll_length >= 32768) throw std::runtime_error("cannot resolve plugin path");
        const auto ini = std::filesystem::path(path).parent_path() / L"MemoryLimits.ini";
        if (memory_limits::create_default_ini(ini))
            graft::log("[AS_MemoryLimits] created MemoryLimits.ini next to plugin DLL");
        const auto limits = memory_limits::read_ini(ini);
        MODULEINFO module{};
        if (!K32GetModuleInformation(GetCurrentProcess(), GetModuleHandleW(nullptr), &module, sizeof(module)))
            throw std::runtime_error("cannot get server image bounds");
        auto* base = static_cast<unsigned char*>(module.lpBaseOfDll);
        const std::span<unsigned char> image(base, module.SizeOfImage);
        const auto layout = memory_limits::resolve(image, reinterpret_cast<std::uintptr_t>(base));
        // GRAFT 0.6.1 releases its wait after 30 seconds. Leave a margin for the final writes.
        FILETIME created{}, exited{}, kernel{}, user{}, now{};
        if (!GetProcessTimes(GetCurrentProcess(), &created, &exited, &kernel, &user))
            throw std::runtime_error("cannot verify startup time");
        GetSystemTimeAsFileTime(&now);
        const auto ticks = [](FILETIME t) { return (std::uint64_t{t.dwHighDateTime} << 32) | t.dwLowDateTime; };
        if (ticks(now) - ticks(created) >= 25ull * 10000000)
            throw std::runtime_error("outside early startup window; no limits changed");
        memory_limits::apply(image, layout, limits);
        graft::log("[AS_MemoryLimits] startup state before patch: Engine context absent, preprocessor not started");
        for (std::size_t i = 0; i < limits.size(); ++i) {
            const auto& site = memory_limits::sites[i];
            graft::log(std::format("[AS_MemoryLimits] {}: {} -> {} {}, RVA {:#x}", memory_limits::key_name(site),
                                  site.vanilla_mb, limits[i], site.unit == 1024 ? "KiB" : "MiB", layout.site[i] + site.imm));
        }
        graft::log("[AS_MemoryLimits] all limits applied; EXE on disk unchanged");
    } catch (const std::exception& error) {
        graft::log(std::string("[AS_MemoryLimits] FAILED: ") + error.what());
    }
}

graft::on<graft::loaded> applied{&apply_memory_limits};
} // namespace
