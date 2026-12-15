#pragma once
#include <array>
#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <span>
#include <string>

namespace memory_limits {
struct Site {
    const wchar_t* key;
    std::uint32_t vanilla_mb;   // in INI units, see `unit`
    std::uint32_t default_mb;
    std::size_t imm = 4;                    // offset of the patched imm32 inside the instruction
    std::uint32_t unit = 1024u * 1024u;     // bytes per INI unit
};

// Keys after the first six fall back to their default, so an INI from an older release keeps working.
inline constexpr std::size_t required_keys = 6;
inline constexpr std::array<Site, 7> sites{{
    {L"GameMB", 32, 64},
    {L"WorldMB", 32, 64},
    {L"MissionMB", 32, 64},
    {L"GameLibMB", 2, 16},
    {L"InitScriptMB", 1, 8},
    {L"EngineMB", 8, 32},
    {L"DefinesKB", 8, 64, 1, 1024},
}};
inline constexpr std::size_t engine_site = 5, defines_site = 6;
using Limits = std::array<std::uint32_t, sites.size()>;

// Everything the plugin touches, found by signature in the loaded image; all values are RVAs.
struct Layout {
    std::array<std::size_t, sites.size()> site{};
    std::size_t engine_context{};      // global pointer to the Engine script context
    std::size_t preproc_ready{};       // lazy-init flag of the preprocessor buffer
};

std::string key_name(const Site& site);
std::uint32_t parse_mb(std::wstring value, std::uint32_t minimum);
bool create_default_ini(const std::filesystem::path& path);
Limits read_ini(const std::filesystem::path& path);
// `pointer_base` is the address absolute pointers inside `image` are based on: the module address
// for the loaded server, the preferred ImageBase for a file mapped without relocations.
Layout resolve(std::span<const unsigned char> image, std::uintptr_t pointer_base);
std::array<unsigned char, 8> instruction(const Site& site, std::uint32_t limit);
void apply(std::span<unsigned char> image, const Layout& layout, const Limits& limits);
void restore(std::span<unsigned char> image, const Layout& layout, const Limits& limits);
} // namespace memory_limits
