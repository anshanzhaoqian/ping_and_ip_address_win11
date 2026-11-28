// ip_lookup.cpp -- Desktop (Win32) C++ version of ip_lookup.py
//
// Features:
//   * Input box for a hostname or IP address
//   * "Start" / "Reset" buttons, multiline read-only output box
//   * DNS resolution -> IPv4/IPv6 detection -> ip2region lookup
//   * Runs `ping -n 5 <host>` and streams its output into the output box
//   * Both xdb databases are embedded in the EXE via RCDATA resources
#define _WIN32_WINNT 0x0601
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <winsock2.h>
#include <ws2tcpip.h>

#include "resource.h"
#include "xdb_searcher.h"

#include <algorithm>
#include <cstring>
#include <string>
#include <vector>

#define WM_APPEND_TEXT (WM_APP + 1)
#define WM_WORK_DONE   (WM_APP + 2)

// ---------------------------------------------------------------- globals
static const uint8_t* g_db4 = nullptr;
static const uint8_t* g_db6 = nullptr;
static size_t g_db4Size = 0;
static size_t g_db6Size = 0;

static HANDLE g_stopEvent = nullptr;   // signalled by Reset
static HANDLE g_pingProc = nullptr;    // current ping process (interlocked)
static volatile bool g_busy = false;   // a worker thread is alive
static volatile bool g_active = false; // worker output should be displayed

struct WorkParams {
    HWND hwnd;
    std::wstring host;
};

// --------------------------------------------------------------- utilities
static std::wstring utf8ToWide(const std::string& s) {
    if (s.empty()) return L"";
    const int n = MultiByteToWideChar(CP_UTF8, 0, s.c_str(), static_cast<int>(s.size()), nullptr, 0);
    std::wstring out(static_cast<size_t>(n > 0 ? n : 0), L'\0');
    if (n > 0) MultiByteToWideChar(CP_UTF8, 0, s.c_str(), static_cast<int>(s.size()), &out[0], n);
    return out;
}

static std::wstring codepageToWide(UINT cp, const char* buf, int len) {
    if (len <= 0) return L"";
    const int n = MultiByteToWideChar(cp, 0, buf, len, nullptr, 0);
    std::wstring out(static_cast<size_t>(n > 0 ? n : 0), L'\0');
    if (n > 0) MultiByteToWideChar(cp, 0, buf, len, &out[0], n);
    return out;
}

static std::string wideToAnsi(const std::wstring& s) {
    const int n = WideCharToMultiByte(CP_ACP, 0, s.c_str(), static_cast<int>(s.size()), nullptr, 0, nullptr, nullptr);
    std::string out(static_cast<size_t>(n > 0 ? n : 0), '\0');
    if (n > 0) WideCharToMultiByte(CP_ACP, 0, s.c_str(), static_cast<int>(s.size()), &out[0], n, nullptr, nullptr);
    return out;
}

static std::wstring toCrLf(const std::wstring& s) {
    std::wstring out;
    out.reserve(s.size() + s.size() / 8);
    for (size_t i = 0; i < s.size(); ++i) {
        if (s[i] == L'\r') {
            out += L"\r\n";
            if (i + 1 < s.size() && s[i + 1] == L'\n') ++i;
        } else if (s[i] == L'\n') {
            out += L"\r\n";
        } else {
            out += s[i];
        }
    }
    return out;
}

static std::wstring trim(const std::wstring& s) {
    size_t b = 0, e = s.size();
    while (b < e && isspace(static_cast<unsigned char>(s[b]))) ++b;
    while (e > b && isspace(static_cast<unsigned char>(s[e - 1]))) --e;
    return s.substr(b, e - b);
}

static void postText(HWND hwnd, const std::wstring& text) {
    if (text.empty()) return;
    const std::wstring s = toCrLf(text);
    wchar_t* buf = new wchar_t[s.size() + 1];
    std::copy(s.begin(), s.end(), buf);
    buf[s.size()] = L'\0';
    if (!PostMessageW(hwnd, WM_APPEND_TEXT, 0, reinterpret_cast<LPARAM>(buf))) delete[] buf;
}

static void appendText(HWND edit, const wchar_t* text) {
    const int len = GetWindowTextLengthW(edit);
    SendMessageW(edit, EM_SETSEL, static_cast<WPARAM>(len), static_cast<LPARAM>(len));
    SendMessageW(edit, EM_REPLACESEL, FALSE, reinterpret_cast<LPARAM>(text));
    SendMessageW(edit, EM_SCROLLCARET, 0, 0);
}

static bool loadResource(int id, const uint8_t** data, size_t* size) {
    HRSRC h = FindResourceW(nullptr, MAKEINTRESOURCEW(id), RT_RCDATA);
    if (!h) return false;
    HGLOBAL hg = LoadResource(nullptr, h);
    const DWORD sz = SizeofResource(nullptr, h);
    LPVOID p = LockResource(hg);
    if (!p || sz == 0) return false;
    *data = static_cast<const uint8_t*>(p);
    *size = sz;
    return true;
}

// --------------------------------------------------------------- ping step
static void doPing(HWND hwnd, const std::wstring& host) {
    std::wstring cmd = L"ping.exe -n 5 ";
    if (host.find(L' ') != std::wstring::npos) cmd += L"\"" + host + L"\"";
    else cmd += host;
    std::vector<wchar_t> cmdline(cmd.begin(), cmd.end());
    cmdline.push_back(L'\0');

    SECURITY_ATTRIBUTES sa{};
    sa.nLength = sizeof(sa);
    sa.bInheritHandle = TRUE;

    HANDLE hOutR = nullptr, hOutW = nullptr, hInR = nullptr, hInW = nullptr;
    if (!CreatePipe(&hOutR, &hOutW, &sa, 0) || !CreatePipe(&hInR, &hInW, &sa, 0)) {
        postText(hwnd, L"\nPing command failed to start (pipe error).\r\n");
        if (hOutR) CloseHandle(hOutR);
        if (hOutW) CloseHandle(hOutW);
        if (hInR) CloseHandle(hInR);
        if (hInW) CloseHandle(hInW);
        return;
    }
    SetHandleInformation(hOutR, HANDLE_FLAG_INHERIT, 0);
    SetHandleInformation(hInW, HANDLE_FLAG_INHERIT, 0);

    STARTUPINFOW si{};
    si.cb = sizeof(si);
    si.dwFlags = STARTF_USESTDHANDLES | STARTF_USESHOWWINDOW;
    si.wShowWindow = SW_HIDE;
    si.hStdInput = hInR;
    si.hStdOutput = hOutW;
    si.hStdError = hOutW;

    PROCESS_INFORMATION pi{};
    const BOOL ok = CreateProcessW(nullptr, cmdline.data(), nullptr, nullptr, TRUE,
                                   CREATE_NO_WINDOW, nullptr, nullptr, &si, &pi);
    CloseHandle(hOutW);
    CloseHandle(hInR);
    CloseHandle(hInW);
    if (!ok) {
        postText(hwnd, L"\nPing command not found on this system.\r\n");
        CloseHandle(hOutR);
        return;
    }

    InterlockedExchangePointer(reinterpret_cast<PVOID*>(&g_pingProc), pi.hProcess);

    char buf[4096];
    DWORD nread = 0;
    postText(hwnd, L"\r\n正在 Ping " + host + L"（5 次请求）...\r\n");
    for (;;) {
        if (!ReadFile(hOutR, buf, sizeof(buf), &nread, nullptr) || nread == 0) break;
        if (WaitForSingleObject(g_stopEvent, 0) == WAIT_OBJECT_0) {
            TerminateProcess(pi.hProcess, 1);
            break;
        }
        postText(hwnd, codepageToWide(CP_OEMCP, buf, static_cast<int>(nread)));
    }
    CloseHandle(hOutR);

    WaitForSingleObject(pi.hProcess, INFINITE);
    DWORD exitCode = 0;
    GetExitCodeProcess(pi.hProcess, &exitCode);
    InterlockedExchangePointer(reinterpret_cast<PVOID*>(&g_pingProc), nullptr);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);

    if (WaitForSingleObject(g_stopEvent, 0) == WAIT_OBJECT_0) {
        postText(hwnd, L"\r\n已停止。\r\n");
    } else if (exitCode != 0) {
        postText(hwnd, L"\nFailed to reach " + host + L"\r\n");
    }
}

// ------------------------------------------------------------ worker thread
static DWORD WINAPI workerThread(LPVOID param) {
    WorkParams* wp = static_cast<WorkParams*>(param);
    const HWND hwnd = wp->hwnd;
    const std::wstring& host = wp->host;

    postText(hwnd, L"正在解析网址: " + host + L"\r\n");

    const std::string hostA = wideToAnsi(host);
    addrinfo hints{};
    hints.ai_family = AF_UNSPEC;
    addrinfo* result = nullptr;
    const int rc = getaddrinfo(hostA.c_str(), nullptr, &hints, &result);
    if (rc != 0 || result == nullptr) {
        const std::string err = rc == 0 ? "unknown error" : gai_strerrorA(rc);
        postText(hwnd, L"无法解析网址: " + codepageToWide(CP_ACP, err.c_str(), static_cast<int>(err.size())));
        PostMessageW(hwnd, WM_WORK_DONE, 0, reinterpret_cast<LPARAM>(wp));
        return 0;
    }

    const bool isV6 = (result->ai_addr->sa_family == AF_INET6);
    uint8_t ip[16] = {};
    size_t ipLen = 4;
    if (isV6) {
        std::memcpy(ip, &reinterpret_cast<sockaddr_in6*>(result->ai_addr)->sin6_addr, 16);
        ipLen = 16;
    } else {
        std::memcpy(ip, &reinterpret_cast<sockaddr_in*>(result->ai_addr)->sin_addr, 4);
    }
    freeaddrinfo(result);

    char ipStr[INET6_ADDRSTRLEN] = {};
    InetNtopA(isV6 ? AF_INET6 : AF_INET, ip, ipStr, sizeof(ipStr));
    postText(hwnd, L"解析到的 IP 地址: " + utf8ToWide(ipStr) + L"\r\n");
    postText(hwnd, isV6 ? L"检测到 IPv6 地址\r\n" : L"检测到 IPv4 地址\r\n");

    const uint8_t* db = isV6 ? g_db6 : g_db4;
    const size_t dbSize = isV6 ? g_db6Size : g_db4Size;
    ip2region::Header header;
    std::string err;
    if (db == nullptr || !ip2region::parseHeader(db, dbSize, header, err)) {
        postText(hwnd, L"binding is not applicable for xdb file: " + utf8ToWide(err));
    } else {
        ip2region::Searcher searcher(db, dbSize, isV6 ? ip2region::Version::IPv6
                                                      : ip2region::Version::IPv4);
        const std::string region = searcher.search(ip);
        postText(hwnd, L"IP 归属地信息: " + utf8ToWide(region) + L"\r\n");
    }

    doPing(hwnd, host);
    postText(hwnd, L"\r\n完成。\r\n");
    PostMessageW(hwnd, WM_WORK_DONE, 0, reinterpret_cast<LPARAM>(wp));
    return 0;
}

// -------------------------------------------------------------- dialog proc
static void centerWindow(HWND hwnd) {
    RECT rc{};
    GetWindowRect(hwnd, &rc);
    const int x = (GetSystemMetrics(SM_CXSCREEN) - (rc.right - rc.left)) / 2;
    const int y = (GetSystemMetrics(SM_CYSCREEN) - (rc.bottom - rc.top)) / 2;
    SetWindowPos(hwnd, nullptr, x, y, 0, 0, SWP_NOSIZE | SWP_NOZORDER);
}

static INT_PTR CALLBACK dialogProc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp) {
    switch (msg) {
    case WM_INITDIALOG:
        centerWindow(hwnd);
        SetWindowTextW(hwnd, L"IP 查询与 Ping 工具");
        SetDlgItemTextW(hwnd, IDC_LABEL_INPUT, L"请输入网址或 IP 地址（例如 www.163.com）：");
        SetDlgItemTextW(hwnd, IDC_START, L"开始(&S)");
        SetDlgItemTextW(hwnd, IDC_RESET, L"重置(&R)");
        SetDlgItemTextW(hwnd, IDC_LABEL_OUTPUT, L"输出结果：");
        return TRUE;

    case WM_COMMAND:
        if (LOWORD(wp) == IDC_START) {
            if (g_busy) return TRUE;
            wchar_t buf[2048]{};
            const int n = GetDlgItemTextW(hwnd, IDC_INPUT, buf, 2048);
            const std::wstring host = trim(std::wstring(buf, n > 0 ? static_cast<size_t>(n) : 0));
            if (host.empty()) {
                MessageBoxW(hwnd, L"请输入网址或 IP 地址", L"提示", MB_ICONINFORMATION | MB_OK);
                return TRUE;
            }
            SetDlgItemTextW(hwnd, IDC_OUTPUT, L"");
            g_busy = true;
            g_active = true;
            EnableWindow(GetDlgItem(hwnd, IDC_START), FALSE);
            ResetEvent(g_stopEvent);
            WorkParams* params = new WorkParams{hwnd, host};
            HANDLE thread = CreateThread(nullptr, 0, workerThread, params, 0, nullptr);
            if (!thread) {
                delete params;
                g_busy = false;
                g_active = false;
                EnableWindow(GetDlgItem(hwnd, IDC_START), TRUE);
            } else {
                CloseHandle(thread);
            }
            return TRUE;
        }
        if (LOWORD(wp) == IDC_RESET) {
            SetEvent(g_stopEvent);
            HANDLE proc = static_cast<HANDLE>(InterlockedExchangePointer(
                reinterpret_cast<PVOID*>(&g_pingProc), nullptr));
            if (proc) TerminateProcess(proc, 0);
            g_active = false;
            SetDlgItemTextW(hwnd, IDC_INPUT, L"");
            SetDlgItemTextW(hwnd, IDC_OUTPUT, L"");
            return TRUE;
        }
        return FALSE;

    case WM_APPEND_TEXT: {
        wchar_t* text = reinterpret_cast<wchar_t*>(lp);
        if (g_active && text) appendText(GetDlgItem(hwnd, IDC_OUTPUT), text);
        delete[] text;
        return TRUE;
    }

    case WM_WORK_DONE:
        delete reinterpret_cast<WorkParams*>(lp);
        g_busy = false;
        g_active = false;
        EnableWindow(GetDlgItem(hwnd, IDC_START), TRUE);
        return TRUE;

    case WM_CLOSE:
        SetEvent(g_stopEvent);
        {
            HANDLE proc = static_cast<HANDLE>(InterlockedExchangePointer(
                reinterpret_cast<PVOID*>(&g_pingProc), nullptr));
            if (proc) TerminateProcess(proc, 0);
        }
        EndDialog(hwnd, 0);
        return TRUE;
    }
    return FALSE;
}

// ------------------------------------------------------------------- entry
int WINAPI wWinMain(HINSTANCE hInstance, HINSTANCE, PWSTR, int) {
    WSADATA wsa{};
    WSAStartup(MAKEWORD(2, 2), &wsa);

    if (!loadResource(IDR_XDB_V4, &g_db4, &g_db4Size) ||
        !loadResource(IDR_XDB_V6, &g_db6, &g_db6Size)) {
        MessageBoxW(nullptr, L"无法从资源中加载 ip2region 数据库。",
                    L"错误", MB_ICONERROR | MB_OK);
        WSACleanup();
        return 1;
    }

    g_stopEvent = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    const INT_PTR result = DialogBoxW(hInstance, MAKEINTRESOURCEW(IDD_MAIN), nullptr, dialogProc);
    CloseHandle(g_stopEvent);
    WSACleanup();
    return result == -1 ? 2 : 0;
}
