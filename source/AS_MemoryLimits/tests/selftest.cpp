#include "../MemoryLimits.hpp"
#include <windows.h>
#include <cassert>
#include <cstring>
#include <iostream>
#include <stdexcept>
#include <vector>

using namespace memory_limits;
template<class F> void rejects(F fn) {
    bool failed = false;
    try { fn(); } catch (const std::exception&) { failed = true; }
    assert(failed);
}

int wmain(int argc, wchar_t** argv) {
    assert(parse_mb(L" 128\t", 32) == 128);
    assert(parse_mb(L"1024", 32) == 1024);
    for (const auto* invalid : {L"", L" ", L"0", L"31", L"-1", L"+128", L"128MB", L"128.0",
                               L"128;comment", L"1025", L"9999999999999999999999999"})
        rejects([&] { parse_mb(invalid, 32); });

    const auto temp = std::filesystem::temp_directory_path() /
                      (L"as_memory_limits_" + std::to_wstring(GetCurrentProcessId()));
    assert(std::filesystem::create_directory(temp));
    const auto ini = temp / L"MemoryLimits.ini";
    rejects([&] { read_ini(ini); });
    rejects([&] { create_default_ini(temp / L"missing_directory" / L"MemoryLimits.ini"); });
    assert(create_default_ini(ini));
    assert(!create_default_ini(ini));
    const auto defaults = read_ini(ini);
    assert((defaults == Limits{64,64,64,16,8,32,64}));
    assert(WritePrivateProfileStringW(L"MemoryLimits", L"WorldMB", L"-1", ini.c_str()));
    rejects([&] { read_ini(ini); });
    assert(WritePrivateProfileStringW(L"MemoryLimits", L"WorldMB", nullptr, ini.c_str()));
    rejects([&] { read_ini(ini); });
    assert(WritePrivateProfileStringW(L"MemoryLimits", L"WorldMB", L"96", ini.c_str()));
    assert(!create_default_ini(ini));
    assert(read_ini(ini)[1] == 96);
    // An INI written by a release that knew only six keys keeps working.
    assert(WritePrivateProfileStringW(L"MemoryLimits", L"DefinesKB", nullptr, ini.c_str()));
    assert(read_ini(ini)[defines_site] == 64);
    assert(WritePrivateProfileStringW(L"MemoryLimits", L"DefinesKB", L"7", ini.c_str()));
    rejects([&] { read_ini(ini); });
    assert(WritePrivateProfileStringW(L"MemoryLimits", L"DefinesKB", L"64", ini.c_str()));
    assert(WritePrivateProfileStringW(L"MemoryLimits", L"EngineMB", std::wstring(200, L'9').c_str(), ini.c_str()));
    rejects([&] { read_ini(ini); });
    assert(std::filesystem::remove(ini));
    assert(std::filesystem::remove(temp));

    if (argc == 1) {
        std::cout << "PASS: INI only. Set DAYZ_SERVER_EXE to check signature compatibility.\n";
        return 0;
    }
    if (argc != 2) return 2;
    // Windows validates the image, without loading it as a module or running its code.
    HANDLE file = CreateFileW(argv[1], GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING, 0, nullptr);
    if (file == INVALID_HANDLE_VALUE) { std::cerr << "Cannot open EXE: " << GetLastError() << '\n'; return 1; }
    HANDLE mapping = CreateFileMappingW(file, nullptr, PAGE_READONLY | SEC_IMAGE_NO_EXECUTE, 0, 0, nullptr);
    CloseHandle(file);
    if (!mapping) { std::cerr << "Invalid or unsupported PE image\n"; return 1; }
    auto* mapped = static_cast<const unsigned char*>(MapViewOfFile(mapping, FILE_MAP_READ, 0, 0, 0));
    CloseHandle(mapping);
    if (!mapped) { std::cerr << "Cannot map EXE\n"; return 1; }
    const auto* dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(mapped);
    const auto* nt = reinterpret_cast<const IMAGE_NT_HEADERS64*>(mapped + dos->e_lfanew);
    if (nt->OptionalHeader.Magic != IMAGE_NT_OPTIONAL_HDR64_MAGIC) {
        std::cerr << "Expected PE32+\n";
        UnmapViewOfFile(mapped);
        return 1;
    }
    const auto preferred_base = nt->OptionalHeader.ImageBase;
    const auto image_size = nt->OptionalHeader.SizeOfImage;
    const auto entry = nt->OptionalHeader.AddressOfEntryPoint;
    auto* data = static_cast<unsigned char*>(VirtualAlloc(nullptr, image_size, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE));
    assert(data);
    const bool copied = ReadProcessMemory(GetCurrentProcess(), mapped, data, image_size, nullptr) != FALSE;
    UnmapViewOfFile(mapped);
    if (!copied) { std::cerr << "Cannot copy image for offline verification\n"; return 1; }
    std::span<unsigned char> image(data, image_size);
    Layout layout{};
    try { layout = resolve(image, preferred_base); }
    catch (const std::exception& error) { std::cerr << "resolve: " << error.what() << '\n'; return 1; }
    for (std::size_t i = 0; i < sites.size(); ++i)
        std::cout << key_name(sites[i]) << " site " << std::hex << layout.site[i] << '\n';
    std::cout << "Engine context " << layout.engine_context << " preprocessor " << layout.preproc_ready << std::dec << '\n';
    rejects([&] { resolve(image.first(sizeof(IMAGE_DOS_HEADER)), preferred_base); });
    const auto original = std::vector<unsigned char>(data, data + image_size);
    // Only the private copy changes. A different call target, an invalid reference or a duplicate
    // project must all fail before the first write.
    const auto game = layout.site[0], world = layout.site[1];
    data[game + 23] ^= 1;
    rejects([&] { resolve(image, preferred_base); });
    data[game + 23] ^= 1;
    std::int32_t disp = INT32_MIN;
    std::memcpy(data + game + 18, &disp, sizeof(disp));
    rejects([&] { resolve(image, preferred_base); });
    std::memcpy(&disp, data + world + 18, sizeof(disp));
    disp += static_cast<std::int32_t>(world - game);
    std::memcpy(data + game + 18, &disp, sizeof(disp));
    rejects([&] { resolve(image, preferred_base); });
    std::memcpy(data + game + 18, original.data() + game + 18, sizeof(disp));
    data[entry] ^= 1;
    rejects([&] { resolve(image, preferred_base); });
    data[entry] ^= 1;
    const auto engine_modrm = layout.site[engine_site] + 10;
    for (unsigned char rm : {4, 5}) {
        data[engine_modrm] = rm;
        rejects([&] { resolve(image, preferred_base); });
    }
    data[engine_modrm] = original[engine_modrm];
    for (const auto offset : {layout.engine_context, layout.preproc_ready}) {
        data[offset] = 1;
        rejects([&] { memory_limits::apply(image, layout, defaults); });
        data[offset] = 0;
        assert(std::memcmp(data, original.data(), image_size) == 0);
    }
    const std::uint32_t world64 = 64u * 1024u * 1024u, world32 = 32u * 1024u * 1024u;
    std::memcpy(data + layout.site[1] + 4, &world64, 4);
    rejects([&] { resolve(image, preferred_base); });
    std::memcpy(data + layout.site[1] + 4, &world32, 4);
    data[layout.site.back()] ^= 1;
    rejects([&] { memory_limits::apply(image, layout, defaults); });
    data[layout.site.back()] ^= 1;
    assert(std::memcmp(data, original.data(), image_size) == 0);
    auto invalid = defaults;
    invalid.back() = 0;
    rejects([&] { memory_limits::apply(image, layout, invalid); });
    assert(std::memcmp(data, original.data(), image_size) == 0);

    DWORD ignored{};
    assert(VirtualProtect(data, image_size, PAGE_READONLY, &ignored));
    const Limits custom{64,256,96,4,2,32,16};
    memory_limits::apply(image, layout, custom);
    auto expected = original;
    for (std::size_t i = 0; i < sites.size(); ++i) {
        const auto bytes = custom[i] * sites[i].unit;
        std::memcpy(expected.data() + layout.site[i] + sites[i].imm, &bytes, sizeof(bytes));
        MEMORY_BASIC_INFORMATION info{};
        assert(VirtualQuery(data + layout.site[i], &info, sizeof(info)));
        assert(info.Protect == PAGE_READONLY);
    }
    assert(std::memcmp(data, expected.data(), image_size) == 0);
    rejects([&] { memory_limits::apply(image, layout, defaults); });
    assert(std::memcmp(data, expected.data(), image_size) == 0);
    rejects([&] { memory_limits::restore(image, layout, defaults); });
    memory_limits::restore(image, layout, custom);
    assert(std::memcmp(data, original.data(), image_size) == 0);
    assert(VirtualFree(data, 0, MEM_RELEASE));
    std::cout << "PASS: INI, seven real sites, PE and startup guards, ambiguous references, conflicts, exact writes, rollback and page protection on a private copy.\n";
}
