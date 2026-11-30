#include "graft/native.hpp"
#include "graft/engine.hpp"
#include "MemoryLimits.hpp"
#include "EngineSpill.hpp"
#include <windows.h>
#include <format>
#include <stdexcept>

GRAFT_PLUGIN("AS_MemoryLimits", 4);

namespace {
using memory_limits::EnginePool;
using memory_limits::sites;
using memory_limits::engine_site;
using memory_limits::defines_site;

memory_limits::EngineSpill spill, defines_spill; // Engine pool; preprocessor buffer
memory_limits::EngineAllocate original_allocate{};

void* allocate(EnginePool* pool, std::uint32_t bytes) {
    auto* owner = pool == spill.pool ? &spill : pool == defines_spill.pool ? &defines_spill : nullptr;
    if (!owner) return original_allocate(pool, bytes);
    auto* result = owner->allocate(bytes, original_allocate);
    if (!result && bytes) {
        graft::log(std::format("[AS_MemoryLimits] {} exhausted: allocation stopped before buffer overflow",
                               memory_limits::key_name(sites[owner == &spill ? engine_site : defines_site])));
        RaiseException(0xc0000017, EXCEPTION_NONCONTINUABLE, 0, nullptr);
    }
    return result;
}

// A live static buffer must look exactly as audited before its allocator slot is replaced.
void check_pool(unsigned char* base, EnginePool* pool, std::uint32_t size, bool synchronized) {
    HANDLE process = GetCurrentProcess();
    EnginePool snapshot{};
    if (!pool || !ReadProcessMemory(process, pool, &snapshot, sizeof(snapshot), nullptr))
        throw std::runtime_error("cannot read existing static buffer");
    const auto begin = reinterpret_cast<std::uintptr_t>(snapshot.begin);
    const auto end = reinterpret_cast<std::uintptr_t>(snapshot.end);
    const auto cursor = reinterpret_cast<std::uintptr_t>(snapshot.cursor);
    if (snapshot.vtable != base + memory_limits::engine_vtable_rva || snapshot.synchronized != synchronized ||
        snapshot.size != size || !begin || end < begin || end - begin != snapshot.size || cursor < begin || cursor > end)
        throw std::runtime_error("unsupported existing static buffer");
    std::array<void*, 12> table{};
    if (!ReadProcessMemory(process, static_cast<void**>(snapshot.vtable) - 1, table.data(), sizeof(table), nullptr) ||
        table[0] != base + memory_limits::engine_rtti_rva)
        throw std::runtime_error("unsupported static buffer RTTI");
    for (std::size_t i = 0; i < memory_limits::engine_vtable_rvas.size(); ++i)
        if (table[i + 1] != base + memory_limits::engine_vtable_rvas[i])
            throw std::runtime_error("unsupported static buffer virtual table");
}

EnginePool* existing_engine_pool(unsigned char* base) {
    HANDLE process = GetCurrentProcess();
    unsigned char* context{};
    EnginePool* pool{};
    if (!ReadProcessMemory(process, base + memory_limits::engine_context_rva, &context, sizeof(context), nullptr))
        throw std::runtime_error("cannot read Engine context");
    if (!context) return nullptr;
    if (!ReadProcessMemory(process, context + 0x198, &pool, sizeof(pool), nullptr))
        throw std::runtime_error("cannot read existing Engine pool");
    check_pool(base, pool, 8u * 1024u * 1024u, true);
    return pool;
}

// The preprocessor creates its buffer lazily on the engine thread. The patched size only reaches a buffer
// created after the patch; one that already exists keeps its vanilla size and gets an extension instead.
void extend_existing_defines(unsigned char* base, std::uint32_t limit) {
    const auto& site = sites[defines_site];
    if (limit == site.vanilla_mb || !base[memory_limits::preproc_ready_rva]) return;
    EnginePool* pool{};
    for (int i = 0; i < 100 && !(pool = *reinterpret_cast<EnginePool**>(base + memory_limits::preproc_pool_rva)); ++i)
        Sleep(10);
    if (!pool) throw std::runtime_error("preprocessor buffer is still being created");
    if (pool->size == limit * site.unit) return;
    check_pool(base, pool, site.vanilla_mb * site.unit, false);
    const auto capacity = static_cast<std::size_t>(limit - site.vanilla_mb) * site.unit;
    auto* extra = static_cast<unsigned char*>(VirtualAlloc(nullptr, capacity, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE));
    if (!extra) throw std::runtime_error("cannot allocate preprocessor extension");
    defines_spill = {pool, extra, capacity};
    if (!defines_spill.install_allocator(reinterpret_cast<void**>(base + memory_limits::engine_vtable_rva), reinterpret_cast<void*>(&allocate))) {
        defines_spill = {};
        VirtualFree(extra, 0, MEM_RELEASE);
        throw std::runtime_error("preprocessor virtual table changed during installation");
    }
    graft::log(std::format("[AS_MemoryLimits] preprocessor buffer already existed: {} + extension {} KiB",
                           site.vanilla_mb, limit - site.vanilla_mb));
}
} // namespace

GRAFT_ON_LOAD() {
    try {
        wchar_t path[32768]{};
        const auto length = GetModuleFileNameW(nullptr, path, 32768);
        if (!length || length >= 32768) throw std::runtime_error("cannot resolve server path");
        const std::filesystem::path exe(path);
        if (_wcsicmp(exe.filename().c_str(), L"DayZServer_x64.exe") != 0)
            throw std::runtime_error("only DayZServer_x64.exe is supported");
        memory_limits::verify_exe(exe);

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
        auto* base = reinterpret_cast<unsigned char*>(GetModuleHandleW(nullptr));
        memory_limits::validate_image({base, memory_limits::image_size});
        original_allocate = reinterpret_cast<memory_limits::EngineAllocate>(base + memory_limits::engine_allocator_rva);
        auto* pool = existing_engine_pool(base);
        if (pool && limits[engine_site] > 8) {
            spill.pool = pool;
            spill.capacity = static_cast<std::size_t>(limits[engine_site] - 8) * 1024u * 1024u;
            spill.extra = static_cast<unsigned char*>(VirtualAlloc(nullptr, spill.capacity, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE));
            if (!spill.extra) throw std::runtime_error("cannot allocate Engine extension");
            EnterCriticalSection(&pool->lock);
            bool patched = false;
            try {
                memory_limits::apply({base, memory_limits::image_size}, limits);
                patched = true;
                if (!spill.install_allocator(reinterpret_cast<void**>(base + memory_limits::engine_vtable_rva), reinterpret_cast<void*>(&allocate)))
                    throw std::runtime_error("Engine virtual table changed during installation");
            } catch (...) {
                if (patched) {
                    try { memory_limits::restore({base, memory_limits::image_size}, limits); }
                    catch (...) {
                        LeaveCriticalSection(&pool->lock);
                        VirtualFree(spill.extra, 0, MEM_RELEASE);
                        spill = {};
                        throw;
                    }
                }
                LeaveCriticalSection(&pool->lock);
                VirtualFree(spill.extra, 0, MEM_RELEASE);
                spill = {};
                throw;
            }
            LeaveCriticalSection(&pool->lock);
            // Existing interned strings retain their addresses; extension lives until process exit.
            graft::log(std::format("[AS_MemoryLimits] Engine pool: existing 8 + extension {} MiB; existing data preserved", limits[engine_site] - 8));
            graft::log("[AS_MemoryLimits] private Engine allocator installed; shared Alloc/SetPos available to KR_MEMSTATS");
            graft::log("[AS_MemoryLimits] KR_MEMSTATS observes the primary Engine arena; the separate Engine extension is not included in its totals");
        } else {
            memory_limits::apply({base, memory_limits::image_size}, limits);
        }
        for (std::size_t i = 0; i < limits.size(); ++i) {
            const auto& site = sites[i];
            graft::log(std::format("[AS_MemoryLimits] {}: {} -> {} {}, RVA {:#x}", memory_limits::key_name(site),
                                  site.vanilla_mb, limits[i], site.unit == 1024 ? "KiB" : "MiB", site.rva + site.imm));
        }
        try {
            extend_existing_defines(base, limits[defines_site]);
            graft::log("[AS_MemoryLimits] all limits applied; EXE on disk unchanged");
        } catch (const std::exception& error) {
            graft::log(std::string("[AS_MemoryLimits] DefinesKB NOT applied (the other limits are active): ") + error.what());
        }
    } catch (const std::exception& error) {
        graft::log(std::string("[AS_MemoryLimits] FAILED: ") + error.what());
    }
}
