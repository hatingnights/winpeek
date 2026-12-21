#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <tlhelp32.h>

#include <cstdlib>
#include <iomanip>
#include <iostream>
#include <string>
#include <vector>

namespace {

struct ProcessInfo {
    DWORD pid;
    DWORD ppid;
    DWORD threads;
    std::string name;
};

struct ModuleInfo {
    std::uintptr_t base;
    DWORD size;
    std::string name;
};

std::string wide_to_utf8(const wchar_t* wstr) {
    if (!wstr || !*wstr) return {};
    int len = WideCharToMultiByte(CP_UTF8, 0, wstr, -1, nullptr, 0, nullptr, nullptr);
    if (len <= 1) return {};
    std::string out(static_cast<std::size_t>(len - 1), '\0');
    WideCharToMultiByte(CP_UTF8, 0, wstr, -1, out.data(), len, nullptr, nullptr);
    return out;
}

std::string json_escape(const std::string& s) {
    std::string out;
    out.reserve(s.size());
    for (char c : s) {
        if (c == '"') out += "\\\"";
        else if (c == '\\') out += "\\\\";
        else out += c;
    }
    return out;
}

std::vector<ProcessInfo> list_processes() {
    std::vector<ProcessInfo> result;
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snap == INVALID_HANDLE_VALUE) return result;

    PROCESSENTRY32W pe{};
    pe.dwSize = sizeof(pe);
    if (Process32FirstW(snap, &pe)) {
        do {
            result.push_back({
                pe.th32ProcessID,
                pe.th32ParentProcessID,
                pe.cntThreads,
                wide_to_utf8(pe.szExeFile)
            });
        } while (Process32NextW(snap, &pe));
    }
    CloseHandle(snap);
    return result;
}

std::vector<ModuleInfo> list_modules(DWORD pid) {
    std::vector<ModuleInfo> result;
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, pid);
    if (snap == INVALID_HANDLE_VALUE) return result;

    MODULEENTRY32W me{};
    me.dwSize = sizeof(me);
    if (Module32FirstW(snap, &me)) {
        do {
            result.push_back({
                reinterpret_cast<std::uintptr_t>(me.modBaseAddr),
                me.modBaseSize,
                wide_to_utf8(me.szModule)
            });
        } while (Module32NextW(snap, &me));
    }
    CloseHandle(snap);
    return result;
}

void print_help() {
    std::cout << "winpeek - Lightweight Windows process & module inspector\n\n"
              << "Usage:\n"
              << "  winpeek [--json]            List running processes\n"
              << "  winpeek --modules <pid>     List loaded modules for PID\n"
              << "  winpeek --help              Show this help\n";
}

} // namespace

int main(int argc, char* argv[]) {
    bool json = false;
    DWORD target_pid = 0;
    bool show_modules = false;

    for (int i = 1; i < argc; ++i) {
        std::string arg = argv[i];
        if (arg == "--help" || arg == "-h") {
            print_help();
            return 0;
        } else if (arg == "--json") {
            json = true;
        } else if (arg == "--modules" && i + 1 < argc) {
            show_modules = true;
            target_pid = static_cast<DWORD>(std::strtoul(argv[++i], nullptr, 10));
        }
    }

    if (show_modules) {
        auto mods = list_modules(target_pid);
        if (json) {
            std::cout << "[\n";
            for (std::size_t i = 0; i < mods.size(); ++i) {
                std::cout << "  {\"base\":\"0x" << std::hex << mods[i].base << std::dec
                          << "\",\"size\":" << mods[i].size
                          << ",\"name\":\"" << json_escape(mods[i].name) << "\"}"
                          << (i + 1 < mods.size() ? "," : "") << "\n";
            }
            std::cout << "]\n";
        } else {
            std::cout << std::left << std::setw(18) << "BASE"
                      << std::setw(12) << "SIZE" << "MODULE\n";
            for (const auto& m : mods) {
                std::cout << "0x" << std::hex << std::setw(16) << std::left << m.base << std::dec
                          << std::setw(12) << m.size << m.name << "\n";
            }
        }
        return 0;
    }

    auto procs = list_processes();
    if (json) {
        std::cout << "[\n";
        for (std::size_t i = 0; i < procs.size(); ++i) {
            std::cout << "  {\"pid\":" << procs[i].pid
                      << ",\"ppid\":" << procs[i].ppid
                      << ",\"threads\":" << procs[i].threads
                      << ",\"name\":\"" << json_escape(procs[i].name) << "\"}"
                      << (i + 1 < procs.size() ? "," : "") << "\n";
        }
        std::cout << "]\n";
    } else {
        std::cout << std::left << std::setw(8) << "PID"
                  << std::setw(8) << "PPID"
                  << std::setw(10) << "THREADS"
                  << "NAME\n";
        for (const auto& p : procs) {
            std::cout << std::left << std::setw(8) << p.pid
                      << std::setw(8) << p.ppid
                      << std::setw(10) << p.threads
                      << p.name << "\n";
        }
    }

    return 0;
}
