#include "MemoryLimits.hpp"
#include <windows.h>
#include <cstring>
#include <format>
#include <stdexcept>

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
        text += key_name(site) + " = " + std::to_string(site.fallback) + "\r\n";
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

std::expected<std::uint32_t, std::string> read_limit(const std::filesystem::path& ini, const Site& site) {
    wchar_t text[128]{};
    const auto fallback = std::to_wstring(site.fallback);
    if (GetPrivateProfileStringW(L"MemoryLimits", site.key, fallback.c_str(), text, 128, ini.c_str()) >= 127)
        return std::unexpected("INI value is too long");
    try {
        return parse_mb(text, site.vanilla);
    } catch (const std::exception& error) {
        return std::unexpected(error.what());
    }
}

std::expected<scan::found, std::string> locate(const std::vector<scan::view>& image, const Site& site) {
    std::expected<scan::found, std::string> hit = std::unexpected("signature not found (another build or already patched)");
    for (const auto& section : image) {
        if (!section.exec) continue;
        auto from = section.base;
        const auto end = section.base + section.bytes.size();
        while (from < end) {
            const auto at = section.find(from, end - from, site.sig);
            if (!at) break;
            if (hit) return std::unexpected("signature is ambiguous (several hits)");
            hit = *at;
            from = at->site + 1;
        }
    }
    return hit;
}

std::expected<std::uintptr_t, std::string> engine_global(const std::vector<scan::view>& image, const scan::found& at) {
    constexpr auto store = scan::sig<"48 89 35 [disp32] 48 8B C6">;
    for (const auto& code : image) {
        if (!code.exec || !code.contains(at.site)) continue;
        // After the imm: `mov r8,...` of 3-4 bytes, then the call; stray E8 bytes inside it point nowhere useful.
        for (const auto factory : code.calls_after(at.site + 8, 12)) {
            if (!code.contains(factory)) continue;
            if (const auto hit = code.find(factory, 0x100, store)) return hit->site + 7 + hit->value;
        }
    }
    return std::unexpected("WinEngine factory not found after the site");
}

std::expected<void, std::string> write_imm(std::uintptr_t at, std::uint32_t value) {
    auto* p = reinterpret_cast<void*>(at);
    DWORD previous{};
    if (!VirtualProtect(p, sizeof(value), PAGE_EXECUTE_READWRITE, &previous))
        return std::unexpected(std::format("VirtualProtect failed ({}), nothing written", GetLastError()));
    std::memcpy(p, &value, sizeof(value));
    FlushInstructionCache(GetCurrentProcess(), p, sizeof(value));
    DWORD ignored{};
    if (!VirtualProtect(p, sizeof(value), previous, &ignored))
        return std::unexpected("written, but page protection was not restored");
    return {};
}
} // namespace memory_limits
