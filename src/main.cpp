#define WIN32_LEAN_AND_MEAN
#define UNICODE
#define _UNICODE
#include <windows.h>
#include <commctrl.h>
#include <psapi.h>
#include <tlhelp32.h>

#include <algorithm>
#include <cstdio>
#include <string>
#include <vector>

namespace {

constexpr UINT_PTR TIMER_REFRESH = 1;
constexpr int IDC_LISTVIEW = 101;
constexpr int IDC_BTN_REFRESH = 102;
constexpr int IDC_BTN_KILL = 103;
constexpr int IDC_LBL_STATS = 104;
constexpr int IDC_BTN_MODULES = 105;

struct ProcEntry {
    DWORD pid;
    DWORD threads;
    double ram_mb;
    std::wstring name;
};

HWND g_hwndList = nullptr;
HWND g_hwndStats = nullptr;
ULONGLONG g_prevIdle = 0;
ULONGLONG g_prevKernel = 0;
ULONGLONG g_prevUser = 0;

ULONGLONG filetime_to_ull(const FILETIME& ft) {
    return (static_cast<ULONGLONG>(ft.dwHighDateTime) << 32) | ft.dwLowDateTime;
}

double get_cpu_usage() {
    FILETIME idle{}, kernel{}, user{};
    if (!GetSystemTimes(&idle, &kernel, &user)) return 0.0;

    ULONGLONG i = filetime_to_ull(idle);
    ULONGLONG k = filetime_to_ull(kernel);
    ULONGLONG u = filetime_to_ull(user);

    if (g_prevKernel == 0 && g_prevUser == 0) {
        g_prevIdle = i;
        g_prevKernel = k;
        g_prevUser = u;
        return 0.0;
    }

    ULONGLONG diffIdle = i - g_prevIdle;
    ULONGLONG diffTotal = (k - g_prevKernel) + (u - g_prevUser);
    g_prevIdle = i;
    g_prevKernel = k;
    g_prevUser = u;

    if (diffTotal == 0) return 0.0;
    double usage = (1.0 - static_cast<double>(diffIdle) / static_cast<double>(diffTotal)) * 100.0;
    return std::clamp(usage, 0.0, 100.0);
}

std::vector<ProcEntry> collect_processes() {
    std::vector<ProcEntry> list;
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snap == INVALID_HANDLE_VALUE) return list;

    PROCESSENTRY32W pe{};
    pe.dwSize = sizeof(pe);
    if (Process32FirstW(snap, &pe)) {
        do {
            double ram_mb = 0.0;
            HANDLE hProc = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_VM_READ, FALSE, pe.th32ProcessID);
            if (hProc) {
                PROCESS_MEMORY_COUNTERS pmc{};
                if (GetProcessMemoryInfo(hProc, &pmc, sizeof(pmc))) {
                    ram_mb = static_cast<double>(pmc.WorkingSetSize) / (1024.0 * 1024.0);
                }
                CloseHandle(hProc);
            }
            list.push_back({pe.th32ProcessID, pe.cntThreads, ram_mb, pe.szExeFile});
        } while (Process32NextW(snap, &pe));
    }
    CloseHandle(snap);

    std::sort(list.begin(), list.end(), [](const ProcEntry& a, const ProcEntry& b) {
        return a.ram_mb > b.ram_mb;
    });
    return list;
}

void refresh_ui() {
    MEMORYSTATUSEX mem{};
    mem.dwLength = sizeof(mem);
    GlobalMemoryStatusEx(&mem);

    double total_gb = static_cast<double>(mem.ullTotalPhys) / (1024.0 * 1024.0 * 1024.0);
    double used_gb = static_cast<double>(mem.ullTotalPhys - mem.ullAvailPhys) / (1024.0 * 1024.0 * 1024.0);
    double cpu = get_cpu_usage();
    auto procs = collect_processes();

    wchar_t stats[256]{};
    std::swprintf(stats, 256, L"CPU: %.1f%%   |   RAM: %.2f / %.2f GB (%lu%%)   |   Processes: %zu",
                  cpu, used_gb, total_gb, mem.dwMemoryLoad, procs.size());
    SetWindowTextW(g_hwndStats, stats);

    SendMessageW(g_hwndList, WM_SETREDRAW, FALSE, 0);
    ListView_DeleteAllItems(g_hwndList);

    for (std::size_t i = 0; i < procs.size(); ++i) {
        wchar_t pid_buf[16]{}, ram_buf[32]{}, thr_buf[16]{};
        std::swprintf(pid_buf, 16, L"%lu", procs[i].pid);
        std::swprintf(ram_buf, 32, L"%.1f MB", procs[i].ram_mb);
        std::swprintf(thr_buf, 16, L"%lu", procs[i].threads);

        LVITEMW item{};
        item.mask = LVIF_TEXT;
        item.iItem = static_cast<int>(i);
        item.pszText = pid_buf;
        ListView_InsertItem(g_hwndList, &item);

        ListView_SetItemText(g_hwndList, static_cast<int>(i), 1, const_cast<LPWSTR>(procs[i].name.c_str()));
        ListView_SetItemText(g_hwndList, static_cast<int>(i), 2, ram_buf);
        ListView_SetItemText(g_hwndList, static_cast<int>(i), 3, thr_buf);
    }

    SendMessageW(g_hwndList, WM_SETREDRAW, TRUE, 0);
    InvalidateRect(g_hwndList, nullptr, FALSE);
}

void inspect_selected_modules(HWND hwnd) {
    int sel = ListView_GetNextItem(g_hwndList, -1, LVNI_SELECTED);
    if (sel < 0) return;

    wchar_t pid_buf[16]{}, name_buf[260]{};
    ListView_GetItemText(g_hwndList, sel, 0, pid_buf, 16);
    ListView_GetItemText(g_hwndList, sel, 1, name_buf, 260);
    DWORD pid = static_cast<DWORD>(std::wcstoul(pid_buf, nullptr, 10));

    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, pid);
    if (snap == INVALID_HANDLE_VALUE) {
        MessageBoxW(hwnd, L"Unable to read modules (access denied or 64/32-bit mismatch).", L"winpeek - Modules", MB_ICONWARNING);
        return;
    }

    std::wstring title = std::wstring(L"Modules: ") + name_buf + L" (PID " + pid_buf + L")";
    HWND modWin = CreateWindowExW(
        0, L"WinPeekModWindow", title.c_str(),
        WS_OVERLAPPEDWINDOW | WS_VISIBLE, CW_USEDEFAULT, CW_USEDEFAULT, 620, 420,
        hwnd, nullptr, GetModuleHandleW(nullptr), nullptr);
    if (!modWin) {
        CloseHandle(snap);
        return;
    }

    HFONT hFont = static_cast<HFONT>(GetStockObject(DEFAULT_GUI_FONT));
    HWND lv = CreateWindowExW(WS_EX_CLIENTEDGE, WC_LISTVIEWW, L"",
        WS_CHILD | WS_VISIBLE | LVS_REPORT | LVS_SINGLESEL,
        8, 8, 588, 365, modWin, nullptr, nullptr, nullptr);
    ListView_SetExtendedListViewStyle(lv, LVS_EX_FULLROWSELECT | LVS_EX_GRIDLINES | LVS_EX_DOUBLEBUFFER);
    SendMessageW(lv, WM_SETFONT, reinterpret_cast<WPARAM>(hFont), TRUE);

    LVCOLUMNW col{};
    col.mask = LVCF_TEXT | LVCF_WIDTH;
    col.pszText = const_cast<LPWSTR>(L"Base Address"); col.cx = 140; ListView_InsertColumn(lv, 0, &col);
    col.pszText = const_cast<LPWSTR>(L"Size (KB)");    col.cx = 100; ListView_InsertColumn(lv, 1, &col);
    col.pszText = const_cast<LPWSTR>(L"Module");       col.cx = 320; ListView_InsertColumn(lv, 2, &col);

    MODULEENTRY32W me{};
    me.dwSize = sizeof(me);
    int idx = 0;
    if (Module32FirstW(snap, &me)) {
        do {
            wchar_t base_buf[32]{}, size_buf[32]{};
            std::swprintf(base_buf, 32, L"0x%p", me.modBaseAddr);
            std::swprintf(size_buf, 32, L"%lu KB", me.modBaseSize / 1024);

            LVITEMW item{};
            item.mask = LVIF_TEXT;
            item.iItem = idx;
            item.pszText = base_buf;
            ListView_InsertItem(lv, &item);
            ListView_SetItemText(lv, idx, 1, size_buf);
            ListView_SetItemText(lv, idx, 2, me.szModule);
            ++idx;
        } while (Module32NextW(snap, &me));
    }
    CloseHandle(snap);
}

void kill_selected_process(HWND hwnd) {
    int sel = ListView_GetNextItem(g_hwndList, -1, LVNI_SELECTED);
    if (sel < 0) return;

    wchar_t pid_buf[16]{};
    ListView_GetItemText(g_hwndList, sel, 0, pid_buf, 16);
    DWORD pid = static_cast<DWORD>(std::wcstoul(pid_buf, nullptr, 10));
    if (pid <= 4) return;

    HANDLE hProc = OpenProcess(PROCESS_TERMINATE, FALSE, pid);
    if (hProc) {
        TerminateProcess(hProc, 1);
        CloseHandle(hProc);
        refresh_ui();
    } else {
        MessageBoxW(hwnd, L"Unable to terminate process (access denied).", L"winpeek", MB_ICONWARNING);
    }
}

LRESULT CALLBACK WndProc(HWND hwnd, UINT msg, WPARAM wParam, LPARAM lParam) {
    switch (msg) {
    case WM_CREATE: {
        HFONT hFont = static_cast<HFONT>(GetStockObject(DEFAULT_GUI_FONT));

        g_hwndStats = CreateWindowExW(0, L"STATIC", L"Loading...",
            WS_CHILD | WS_VISIBLE, 12, 12, 560, 22, hwnd,
            reinterpret_cast<HMENU>(IDC_LBL_STATS), nullptr, nullptr);
        SendMessageW(g_hwndStats, WM_SETFONT, reinterpret_cast<WPARAM>(hFont), TRUE);

        HWND btnRefresh = CreateWindowExW(0, L"BUTTON", L"Refresh",
            WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON, 490, 8, 82, 26, hwnd,
            reinterpret_cast<HMENU>(IDC_BTN_REFRESH), nullptr, nullptr);
        SendMessageW(btnRefresh, WM_SETFONT, reinterpret_cast<WPARAM>(hFont), TRUE);

        HWND btnModules = CreateWindowExW(0, L"BUTTON", L"Modules",
            WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON, 578, 8, 85, 26, hwnd,
            reinterpret_cast<HMENU>(IDC_BTN_MODULES), nullptr, nullptr);
        SendMessageW(btnModules, WM_SETFONT, reinterpret_cast<WPARAM>(hFont), TRUE);

        HWND btnKill = CreateWindowExW(0, L"BUTTON", L"End Task",
            WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON, 669, 8, 88, 26, hwnd,
            reinterpret_cast<HMENU>(IDC_BTN_KILL), nullptr, nullptr);
        SendMessageW(btnKill, WM_SETFONT, reinterpret_cast<WPARAM>(hFont), TRUE);

        g_hwndList = CreateWindowExW(WS_EX_CLIENTEDGE, WC_LISTVIEWW, L"",
            WS_CHILD | WS_VISIBLE | LVS_REPORT | LVS_SINGLESEL | LVS_SHOWSELALWAYS,
            12, 42, 745, 460, hwnd, reinterpret_cast<HMENU>(IDC_LISTVIEW), nullptr, nullptr);
        ListView_SetExtendedListViewStyle(g_hwndList, LVS_EX_FULLROWSELECT | LVS_EX_GRIDLINES | LVS_EX_DOUBLEBUFFER);
        SendMessageW(g_hwndList, WM_SETFONT, reinterpret_cast<WPARAM>(hFont), TRUE);

        LVCOLUMNW col{};
        col.mask = LVCF_TEXT | LVCF_WIDTH;

        col.pszText = const_cast<LPWSTR>(L"PID");
        col.cx = 80;
        ListView_InsertColumn(g_hwndList, 0, &col);

        col.pszText = const_cast<LPWSTR>(L"Process Name");
        col.cx = 380;
        ListView_InsertColumn(g_hwndList, 1, &col);

        col.pszText = const_cast<LPWSTR>(L"RAM Usage");
        col.cx = 140;
        ListView_InsertColumn(g_hwndList, 2, &col);

        col.pszText = const_cast<LPWSTR>(L"Threads");
        col.cx = 110;
        ListView_InsertColumn(g_hwndList, 3, &col);

        refresh_ui();
        SetTimer(hwnd, TIMER_REFRESH, 1500, nullptr);
        break;
    }
    case WM_SIZE: {
        int w = LOWORD(lParam);
        int h = HIWORD(lParam);
        if (g_hwndList) {
            MoveWindow(g_hwndList, 12, 42, w - 24, h - 54, TRUE);
        }
        break;
    }
    case WM_TIMER:
        if (wParam == TIMER_REFRESH) refresh_ui();
        break;
    case WM_COMMAND:
        if (LOWORD(wParam) == IDC_BTN_REFRESH) refresh_ui();
        else if (LOWORD(wParam) == IDC_BTN_MODULES) inspect_selected_modules(hwnd);
        else if (LOWORD(wParam) == IDC_BTN_KILL) kill_selected_process(hwnd);
        break;
    case WM_NOTIFY: {
        auto* nm = reinterpret_cast<NMHDR*>(lParam);
        if (nm->idFrom == IDC_LISTVIEW && nm->code == NM_DBLCLK) {
            inspect_selected_modules(hwnd);
        }
        break;
    }
    case WM_DESTROY:
        KillTimer(hwnd, TIMER_REFRESH);
        PostQuitMessage(0);
        break;
    default:
        return DefWindowProcW(hwnd, msg, wParam, lParam);
    }
    return 0;
}

} // namespace

int WINAPI WinMain(HINSTANCE hInst, HINSTANCE, LPSTR, int nCmdShow) {
    INITCOMMONCONTROLSEX icc{sizeof(icc), ICC_LISTVIEW_CLASSES};
    InitCommonControlsEx(&icc);

    WNDCLASSW wc{};
    wc.lpfnWndProc = WndProc;
    wc.hInstance = hInst;
    wc.lpszClassName = L"WinPeekWindow";
    wc.hCursor = LoadCursorW(nullptr, IDC_ARROW);
    wc.hbrBackground = reinterpret_cast<HBRUSH>(COLOR_WINDOW + 1);
    RegisterClassW(&wc);

    WNDCLASSW mwc{};
    mwc.lpfnWndProc = DefWindowProcW;
    mwc.hInstance = hInst;
    mwc.lpszClassName = L"WinPeekModWindow";
    mwc.hCursor = LoadCursorW(nullptr, IDC_ARROW);
    mwc.hbrBackground = reinterpret_cast<HBRUSH>(COLOR_WINDOW + 1);
    RegisterClassW(&mwc);

    HWND hwnd = CreateWindowExW(
        0, wc.lpszClassName, L"winpeek - System & Process Monitor",
        WS_OVERLAPPEDWINDOW, CW_USEDEFAULT, CW_USEDEFAULT, 785, 555,
        nullptr, nullptr, hInst, nullptr);

    if (!hwnd) return 1;
    ShowWindow(hwnd, nCmdShow);
    UpdateWindow(hwnd);

    MSG msg{};
    while (GetMessageW(&msg, nullptr, 0, 0)) {
        TranslateMessage(&msg);
        DispatchMessageW(&msg);
    }
    return static_cast<int>(msg.wParam);
}
