#include "MemoryLimits.hpp"
#include "graft/scan.hpp"
#include <windows.h>
#include <algorithm>
#include <cstring>
#include <format>
#include <stdexcept>
#include <vector>

namespace memory_limits {
namespace {
void require(bool ok, const char* message) {
    if (!ok) throw std::runtime_error(message);
}
} // namespace

std::string key_name(const Site& site) {
    std::string result;
    for (wchar_t c : std::wstring_view(site.key)) result += static_cast<char>(c);
    return result;
}

std::uint32_t parse_mb(std::wstring value, std::uint32_t minimum) {
    const auto first = value.find_first_not_of(L" \t\r\n");
    require(first != std::wstring::npos, "empty memory limit");
    value = value.substr(first, value.find_last_not_of(L" \t\r\n") - first + 1);
    std::uint32_t result = 0;
    for (wchar_t c : value) {
        require(c >= L'0' && c <= L'9', "memory limits must be decimal integers");
        result = result * 10 + static_cast<unsigned>(c - L'0');
        require(result <= 1024, "memory limit exceeds 1024");
    }
    require(result >= minimum, "memory limit is below the vanilla minimum");
    return result;
}

bool create_default_ini(const std::filesystem::path& path) {
    std::string text = "[MemoryLimits]\r\n";
    for (const auto& site : sites)
        text += key_name(site) + " = " + std::to_string(site.default_mb) + "\r\n";
    const auto file = CreateFileW(path.c_str(), GENERIC_WRITE, FILE_SHARE_READ, nullptr,
                                  CREATE_NEW, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (file == INVALID_HANDLE_VALUE) {
        if (GetLastError() == ERROR_FILE_EXISTS) return false;
        throw std::runtime_error("cannot create MemoryLimits.ini next to plugin DLL");
    }
    DWORD written{};
    const bool ok = WriteFile(file, text.data(), static_cast<DWORD>(text.size()), &written, nullptr) &&
                    written == text.size();
    CloseHandle(file);
    if (!ok) DeleteFileW(path.c_str());
    require(ok, "cannot write default MemoryLimits.ini");
    return true;
}

Limits read_ini(const std::filesystem::path& path) {
    require(std::filesystem::is_regular_file(path), "MemoryLimits.ini is missing");
    Limits result{};
    for (std::size_t i = 0; i < sites.size(); ++i) {
        wchar_t text[128]{};
        const auto fallback = i < required_keys ? std::wstring() : std::to_wstring(sites[i].default_mb);
        const auto count = GetPrivateProfileStringW(L"MemoryLimits", sites[i].key, fallback.c_str(), text, 128, path.c_str());
        require(count < 127, "INI value is too long");
        try {
            result[i] = parse_mb(text, sites[i].vanilla_mb);
        } catch (const std::exception& error) {
            throw std::runtime_error(key_name(sites[i]) + ": " + error.what());
        }
    }
    return result;
}

namespace {
using graft::scan::sig;
using graft::scan::view;
using graft::scan::pattern_view;

// Relative operands and compiler-selected registers vary between builds. Resolve their targets
// separately. An RVA is never reused from an earlier EXE.
constexpr auto module_load = sig<"C7 44 24 20 ?? ?? ?? ?? 4C&FE 8B C8&F8 4C 8D 45 ?? 48 8B 15 [disp32] E8 ?? ?? ?? ??">;
constexpr auto init_script = sig<"C7 44 24 20 00 00 10 00 4C&FE 8B C8&F8 4C&FE 8B C0&F8 48 8D 54 24 ?? 48 8B 0D [disp32] E8 ?? ?? ?? ??">;
constexpr auto engine_load = sig<"C7 44 24 20 00 00 80 00 4C&FE 8B 00&F8 E8 [disp32] 48 85 C0">;
constexpr auto engine_name = sig<"48 8D 0D [disp32]">;
constexpr auto engine_check = sig<"E8 [disp32] 84 C0 75 ??">;
constexpr auto engine_present = sig<"48 83 3D [disp32] 00 0F 95 C0 C3">;
constexpr auto preprocessor = sig<"45 33 C0 BA 00 20 00 00 48 8D 4C 24 ?? E8 [disp32] 90 48 8B 10 48 C7 00 00 00 00 00">;
constexpr auto ready_check = sig<"80 3D [disp32] 00 0F 85 ?? ?? ?? ?? C6 05 ?? ?? ?? ?? 01">;
// Same MSVC entry shape as GRAFT 0.6.1 entry_hold::known_entry. A match alone does not prove a hold.
constexpr auto exe_entry = sig<"48 83 EC 28 E8 ?? ?? ?? ?? 48 83 C4 28 E9 ?? ?? ?? ??">;

struct Image {
    std::span<const unsigned char> bytes;
    view code{}, data{}, strings{}; // view bases are RVAs, even for an offline EXE

    static bool covers(const view& section, std::size_t at, std::size_t size) {
        return section.contains(at) && size <= section.bytes.size() - (at - section.base);
    }
    std::size_t rip(std::size_t field, const view& section, std::size_t size, std::size_t trailing = 0) const {
        require(covers(code, field, 4), "relative operand outside .text");
        std::int32_t displacement;
        std::memcpy(&displacement, bytes.data() + field, 4);
        const auto target = static_cast<std::int64_t>(field + 4 + trailing) + displacement;
        require(target >= 0 && covers(section, target, size), "relative target outside expected section");
        return static_cast<std::size_t>(target);
    }
    bool named(std::size_t at, const char* name) const {
        const auto size = std::strlen(name) + 1;
        return covers(strings, at, size) && std::memcmp(bytes.data() + at, name, size) == 0;
    }
    std::size_t unique(pattern_view pattern, const char* what, std::size_t begin, std::size_t end) const {
        require(end >= begin && covers(code, begin, end - begin), "invalid signature search range");
        const auto hit = code.find(begin, end - begin, pattern);
        if (!hit) throw std::runtime_error(std::string(what) + ": signature not found");
        if (code.find(hit->site + 1, end - hit->site - 1, pattern))
            throw std::runtime_error(std::string(what) + ": ambiguous signature");
        return hit->site;
    }
    std::size_t unique(pattern_view pattern, const char* what) const {
        return unique(pattern, what, code.base, code.base + code.bytes.size());
    }
};

Image map(std::span<const unsigned char> bytes) {
    require(bytes.size() >= sizeof(IMAGE_DOS_HEADER), "invalid DOS header");
    IMAGE_DOS_HEADER dos{};
    std::memcpy(&dos, bytes.data(), sizeof(dos));
    IMAGE_NT_HEADERS64 nt{};
    require(dos.e_magic == IMAGE_DOS_SIGNATURE && dos.e_lfanew > 0 &&
            static_cast<std::size_t>(dos.e_lfanew) <= bytes.size() && sizeof(nt) <= bytes.size() - dos.e_lfanew,
            "invalid PE header");
    std::memcpy(&nt, bytes.data() + dos.e_lfanew, sizeof(nt));
    require(nt.Signature == IMAGE_NT_SIGNATURE && nt.FileHeader.Machine == IMAGE_FILE_MACHINE_AMD64 &&
            nt.FileHeader.SizeOfOptionalHeader == sizeof(IMAGE_OPTIONAL_HEADER64) &&
            nt.OptionalHeader.Magic == IMAGE_NT_OPTIONAL_HDR64_MAGIC && nt.OptionalHeader.SizeOfImage == bytes.size(),
            "not the x64 server image");
    Image image{bytes};
    const auto first = dos.e_lfanew + sizeof(nt);
    require(nt.FileHeader.NumberOfSections <= (bytes.size() - first) / sizeof(IMAGE_SECTION_HEADER), "invalid section table");
    for (unsigned i = 0; i < nt.FileHeader.NumberOfSections; ++i) {
        IMAGE_SECTION_HEADER section{};
        std::memcpy(&section, bytes.data() + first + i * sizeof(section), sizeof(section));
        const auto flags = section.Characteristics;
        if (!(flags & IMAGE_SCN_MEM_READ) || !section.Misc.VirtualSize) continue;
        const std::size_t start = section.VirtualAddress, size = section.Misc.VirtualSize;
        require(start <= bytes.size() && size <= bytes.size() - start, "section outside the image");
        const bool exec = (flags & IMAGE_SCN_MEM_EXECUTE) != 0, writable = (flags & IMAGE_SCN_MEM_WRITE) != 0;
        view* target = nullptr;
        if (exec && !writable && std::memcmp(section.Name, ".text", 6) == 0) target = &image.code;
        if (!exec && writable && std::memcmp(section.Name, ".data", 6) == 0) target = &image.data;
        if (!exec && !writable && std::memcmp(section.Name, ".rdata", 7) == 0) target = &image.strings;
        if (!target) continue;
        require(target->bytes.empty(), "duplicate PE section");
        // A loader or another plugin may have split the section into several readable regions.
        for (auto pos = start; pos < start + size;) {
            MEMORY_BASIC_INFORMATION region{};
            const auto* at = bytes.data() + pos;
            require(VirtualQuery(at, &region, sizeof(region)) && region.State == MEM_COMMIT &&
                    !(region.Protect & (PAGE_NOACCESS | PAGE_GUARD)), "unreadable PE section");
            pos += region.RegionSize - (reinterpret_cast<std::uintptr_t>(at) - reinterpret_cast<std::uintptr_t>(region.BaseAddress));
        }
        *target = {bytes.subspan(start, size), start, exec};
    }
    require(!image.code.bytes.empty() && !image.data.bytes.empty() && !image.strings.bytes.empty(), "missing server sections");
    const auto entry = nt.OptionalHeader.AddressOfEntryPoint;
    require(image.code.find(entry, exe_entry.size(), exe_entry).has_value(), "unsupported EXE entry for GRAFT early loading");
    return image;
}

void require_limit(std::span<const unsigned char> image, std::size_t rva, const Site& site, std::uint32_t limit,
                   const char* message) {
    const auto expected = instruction(site, limit);
    if (rva > image.size() || site.imm + 4 > image.size() - rva || std::memcmp(image.data() + rva, expected.data(), site.imm + 4) != 0)
        throw std::runtime_error(key_name(site) + ": " + message);
}

bool startup_clear(std::span<const unsigned char> image, const Layout& layout) {
    std::uintptr_t context{};
    unsigned char started{};
    return layout.engine_context <= image.size() && sizeof(context) <= image.size() - layout.engine_context &&
           layout.preproc_ready < image.size() &&
           ReadProcessMemory(GetCurrentProcess(), image.data() + layout.engine_context, &context, sizeof(context), nullptr) &&
           ReadProcessMemory(GetCurrentProcess(), image.data() + layout.preproc_ready, &started, 1, nullptr) &&
           !context && started == 0;
}

void write_limits(std::span<unsigned char> image, const Layout& layout, const Limits& limits) {
    SYSTEM_INFO system{};
    GetSystemInfo(&system);
    struct Page { unsigned char* at; DWORD previous; };
    std::vector<Page> pages;
    std::array<std::uint32_t, sites.size()> previous{};
    for (std::size_t i = 0; i < sites.size(); ++i) {
        auto* field = image.data() + layout.site[i] + sites[i].imm;
        std::memcpy(&previous[i], field, sizeof(previous[i]));
        for (auto* byte : {field, field + 3}) {
            auto* at = byte - reinterpret_cast<std::uintptr_t>(byte) % system.dwPageSize;
            if (std::none_of(pages.begin(), pages.end(), [at](const auto& p) { return p.at == at; }))
                pages.push_back({at, 0});
        }
    }
    const auto protect = [&](bool writable) {
        bool ok = true;
        for (auto& page : pages) {
            if (!writable && !page.previous) continue;
            DWORD old{};
            if (!VirtualProtect(page.at, system.dwPageSize, writable ? PAGE_EXECUTE_READWRITE : page.previous, &old))
                ok = false;
            else if (!page.previous) page.previous = old;
        }
        return ok;
    };
    const auto write = [&](bool rollback) {
        for (std::size_t i = 0; i < sites.size(); ++i) {
            const auto bytes = rollback ? previous[i] : limits[i] * sites[i].unit;
            std::memcpy(image.data() + layout.site[i] + sites[i].imm, &bytes, sizeof(bytes));
        }
        return FlushInstructionCache(GetCurrentProcess(), image.data(), image.size()) != FALSE;
    };
    require(startup_clear(image, layout), "engine or preprocessor already started; no limits changed");
    const bool writable = protect(true);
    if (!writable || !startup_clear(image, layout)) {
        require(protect(false), "CRITICAL: no bytes changed, page protection not restored");
        throw std::runtime_error(writable ? "startup changed before patch; no limits changed" : "VirtualProtect failed; no limits changed");
    }
    const bool flushed = write(false);
    if (!flushed || !protect(false)) {
        const bool rolled_back = (!flushed || protect(true)) && write(true);
        const bool restored = protect(false);
        require(rolled_back && restored, "CRITICAL: rollback or page protection failed; check process state");
        throw std::runtime_error("cache flush or page protection failed; previous values restored");
    }
    require(startup_clear(image, layout), "CRITICAL: startup raced patch; constants written, actual limits unknown");
}
} // namespace

std::array<unsigned char, 8> instruction(const Site& site, std::uint32_t limit) {
    std::array<unsigned char, 8> result{};
    constexpr unsigned char mov_rsp20[] = {0xc7, 0x44, 0x24, 0x20}, mov_edx = 0xba;
    if (site.imm == 4) std::memcpy(result.data(), mov_rsp20, 4);
    else result[0] = mov_edx;
    const auto bytes = limit * site.unit;
    std::memcpy(result.data() + site.imm, &bytes, 4);
    return result;
}

Layout resolve(std::span<const unsigned char> bytes, std::uintptr_t pointer_base) {
    const auto image = map(bytes);
    Layout layout{};

    // The four project loads must agree on one callee. Match each project by its full name.
    constexpr std::array names{"scripts/editor/projects/Game.sproj", "scripts/editor/projects/World.sproj",
                               "scripts/editor/projects/Mission.sproj", "scripts/editor/projects/GameLib.sproj"};
    std::size_t module_loader{};
    const auto end = image.code.base + image.code.bytes.size();
    for (auto from = image.code.base; from < end;) {
        const auto hit = image.code.find(from, end - from, module_load);
        if (!hit) break;
        const auto at = hit->site;
        from = at + 1;
        const auto slot = image.rip(at + module_load.hole, image.data, sizeof(std::uintptr_t));
        std::uintptr_t name{};
        std::memcpy(&name, bytes.data() + slot, sizeof(name));
        if (name < pointer_base) continue;
        for (std::size_t i = 0; i < names.size(); ++i) {
            if (!image.named(name - pointer_base, names[i])) continue;
            if (layout.site[i]) throw std::runtime_error(key_name(sites[i]) + ": ambiguous project reference");
            const auto call = image.rip(at + module_load.size() - 4, image.code, 1);
            require(!module_loader || call == module_loader, "project calls disagree on the loader");
            module_loader = call;
            layout.site[i] = at;
        }
    }
    for (std::size_t i = 0; i < names.size(); ++i)
        if (!layout.site[i]) throw std::runtime_error(key_name(sites[i]) + ": project reference not found");

    const auto init = image.unique(init_script, "InitScriptMB");
    image.rip(init + init_script.hole, image.data, sizeof(std::uintptr_t));
    image.rip(init + init_script.size() - 4, image.code, 1);
    layout.site[4] = init;

    // The same conditional branch skips the Engine constructor when the context already exists.
    const auto engine = image.unique(engine_load, "EngineMB");
    // With mod=00, r/m 4 or 5 consumes a SIB or displacement before the call.
    const auto rm = bytes[engine + engine_load.hole - 2] & 7;
    require(rm != 4 && rm != 5, "EngineMB: unexpected addressing mode before call");
    image.rip(engine + engine_load.hole, image.code, 1);
    constexpr std::size_t argument_setup = 64; // short branch, name and arguments before the size
    const auto check = image.unique(engine_check, "Engine context test", engine - argument_setup, engine);
    const auto branch = static_cast<std::int8_t>(bytes[check + engine_check.size() - 1]);
    require(branch > 0, "backward Engine branch");
    const auto skip = check + engine_check.size() + branch;
    require(skip > engine + engine_load.size() && image.code.contains(skip), "Engine branch does not skip creation");
    const auto test = image.rip(check + engine_check.hole, image.code, engine_present.size());
    require(image.code.find(test, engine_present.size(), engine_present).has_value(), "unsupported Engine context test");
    layout.engine_context = image.rip(test + engine_present.hole, image.data, sizeof(std::uintptr_t), 1);
    const auto name = image.unique(engine_name, "Engine name", check + engine_check.size(), engine);
    require(image.named(image.rip(name + engine_name.hole, image.strings, 1), "Enfusion game engine"),
            "unexpected Engine name");
    layout.site[engine_site] = engine;

    // Keep the flag test and store tied together without matching the unrelated setup in between.
    const auto buffer = image.unique(preprocessor, "DefinesKB");
    image.rip(buffer + preprocessor.hole, image.code, 1);
    const auto guard = image.unique(ready_check, "DefinesKB init guard", buffer - argument_setup, buffer);
    layout.preproc_ready = image.rip(guard + ready_check.hole, image.data, 1, 1);
    require(layout.preproc_ready == image.rip(guard + ready_check.size() - 5, image.data, 1, 1),
            "DefinesKB: lazy-init flag test and store disagree");
    require(image.rip(guard + 9, image.code, 1) > buffer + preprocessor.size(), "DefinesKB: unexpected branch");
    layout.site[defines_site] = buffer + 3;

    for (std::size_t i = 0; i < sites.size(); ++i)
        require_limit(bytes, layout.site[i], sites[i], sites[i].vanilla_mb, "resolved site does not hold the vanilla limit");
    return layout;
}

void apply(std::span<unsigned char> image, const Layout& layout, const Limits& limits) {
    for (std::size_t i = 0; i < sites.size(); ++i) {
        require(limits[i] >= sites[i].vanilla_mb && limits[i] <= 1024, "invalid memory limit");
        require_limit(image, layout.site[i], sites[i], sites[i].vanilla_mb, "instruction mismatch or another memory patch is active");
    }
    write_limits(image, layout, limits);
}

void restore(std::span<unsigned char> image, const Layout& layout, const Limits& limits) {
    Limits vanilla{};
    for (std::size_t i = 0; i < sites.size(); ++i) {
        require_limit(image, layout.site[i], sites[i], limits[i], "rollback refused: patch changed by another writer");
        vanilla[i] = sites[i].vanilla_mb;
    }
    write_limits(image, layout, vanilla);
}
} // namespace memory_limits
