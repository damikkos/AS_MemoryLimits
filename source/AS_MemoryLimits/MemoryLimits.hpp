// Sites are found by signature in the game image (any build: server, client, Diag) instead of a pinned EXE hash and
// RVAs. EngineMB is an imm32 like the rest, written before the engine exists: graft 0.6.1 holds the exe entry until
// plugins load.
#pragma once
#include <array>
#include <cstddef>
#include <cstdint>
#include <expected>
#include <filesystem>
#include <string>
#include <vector>

#include "graft/scan.hpp"

namespace memory_limits {
namespace scan = graft::scan;

inline constexpr std::uint32_t KiB = 1024, MiB = 1024 * 1024;

// The table size is the imm32 of `mov dword [rsp+20h], imm` (or `mov edx, imm`) before the creator call. The vanilla
// value is part of the signature: another build or an already patched site is "not found", never a blind write.
struct Site {
    const wchar_t* key;
    std::uint32_t vanilla;  // INI units
    std::uint32_t fallback; // INI key missing
    std::uint32_t unit;     // bytes per INI unit
    scan::pattern_view sig;
    std::size_t imm;        // offset of the imm32 inside the signature
};

inline constexpr auto game_sig     = scan::sig<"C7 44 24 20 00 00 00 02 4C 8B CE 4C 8D 45 ?? 48 8B 15 ?? ?? ?? ?? E8">;
inline constexpr auto world_sig    = scan::sig<"C7 44 24 20 00 00 00 02 4D 8B CE 4C 8D 45 ?? 48 8B 15 ?? ?? ?? ?? E8">;
inline constexpr auto mission_sig  = scan::sig<"C7 44 24 20 00 00 00 02 4D 8B CF 4C 8D 45 ?? 48 8B 15 ?? ?? ?? ?? E8">;
inline constexpr auto gamelib_sig  = scan::sig<"C7 44 24 20 00 00 20 00 4C 8B CF 4C 8D 45 ?? 48 8B 15 ?? ?? ?? ?? E8">;
inline constexpr auto init_sig     = scan::sig<"C7 44 24 20 00 00 10 00 4D 8B CE 4C 8B C6 48 8D 54 24 60 48 8B 0D">;
// mov edx,2000h; lea rcx,[rsp+48h]; call make; nop; mov rdx,[rax]; mov qword [rax],0; mov rcx,[rip+pool]; mov [rip+pool],rdx
inline constexpr auto defines_sig  =
    scan::sig<"BA 00 20 00 00 48 8D 4C 24 48 E8 ?? ?? ?? ?? 90 48 8B 10 48 C7 00 00 00 00 00 48 8B 0D [disp32] 48 89 15">;

// mov dword [rsp+20h],800000h; mov r8,[r13|r12|r15]; call WinEngine factory — size of the engine string table
// (enf::IStaticBuffer), the 5th argument; the constructor creates the table once. The modrm reg field must be r8:
// InitScriptMB set to 8 MiB turns its own site into `...00 00 80 00 4D 8B CE` (mov r9, r14).
inline constexpr auto engine_sig   = scan::sig<"C7 44 24 20 00 00 80 00 4D 8B 00&38">;

inline constexpr std::array<Site, 7> sites{{
    {L"GameMB", 32, 64, MiB, game_sig, 4},
    {L"WorldMB", 32, 64, MiB, world_sig, 4},
    {L"MissionMB", 32, 64, MiB, mission_sig, 4},
    {L"GameLibMB", 2, 16, MiB, gamelib_sig, 4},
    {L"InitScriptMB", 1, 8, MiB, init_sig, 4},
    {L"DefinesKB", 8, 64, KiB, defines_sig, 1},
    {L"EngineMB", 8, 32, MiB, engine_sig, 4},
}};
inline constexpr std::size_t defines_site = 5, engine_site = 6;

// Preprocessor buffer global: `mov rcx,[rip+disp32]` of the DefinesKB signature ends at +33.
inline std::uintptr_t defines_pool(const scan::found& at) { return at.site + 33 + at.value; }

// The engine global: the factory called right after the EngineMB site stores the new engine with
// `mov [rip+disp32],rsi; mov rax,rsi`. Not null at plugin load — the table already exists and the imm32 is too late.
std::expected<std::uintptr_t, std::string> engine_global(const std::vector<scan::view>& image, const scan::found& at);

std::string key_name(const Site& site);
std::uint32_t parse_mb(std::wstring value, std::uint32_t minimum); // throws on a bad value
bool create_default_ini(const std::filesystem::path& path);
std::expected<std::uint32_t, std::string> read_limit(const std::filesystem::path& ini, const Site& site);
// Exactly one hit in the executable sections, otherwise the reason.
std::expected<scan::found, std::string> locate(const std::vector<scan::view>& image, const Site& site);
std::expected<void, std::string> write_imm(std::uintptr_t at, std::uint32_t value);
} // namespace memory_limits
