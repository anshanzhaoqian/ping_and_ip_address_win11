// test_xdb.cpp -- console harness used to verify the C++ port against known IPs
#define _WIN32_WINNT 0x0601
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <winsock2.h>
#include <ws2tcpip.h>

#include <cstdio>
#include <fstream>
#include <iterator>
#include <string>
#include <vector>
#include "xdb_searcher.h"

static bool load(const char* path, std::vector<uint8_t>& out) {
    std::ifstream f(path, std::ios::binary);
    if (!f) return false;
    out.assign(std::istreambuf_iterator<char>(f), std::istreambuf_iterator<char>());
    return !out.empty();
}

static void run(const char* path, ip2region::Version ver,
                const char* const* ips, int count) {
    std::vector<uint8_t> data;
    if (!load(path, data)) {
        std::printf("FAILED to open %s\n", path);
        return;
    }
    ip2region::Header h;
    std::string err;
    const bool ok = ip2region::parseHeader(data.data(), data.size(), h, err);
    std::printf("%s: size=%zu header_ok=%d version=%u ipVersion=%u policy=%u\n",
                path, data.size(), ok ? 1 : 0, h.version, h.ipVersion, h.indexPolicy);
    if (!ok) {
        std::printf("  error: %s\n", err.c_str());
        return;
    }
    ip2region::Searcher s(data.data(), data.size(), ver);
    const bool v6 = (ver == ip2region::Version::IPv6);
    for (int i = 0; i < count; ++i) {
        uint8_t ip[16] = {};
        if (InetPtonA(v6 ? AF_INET6 : AF_INET, ips[i], ip) != 1) {
            std::printf("  %-24s -> INVALID IP\n", ips[i]);
            continue;
        }
        std::printf("  %-24s -> %s\n", ips[i], s.search(ip).c_str());
    }
}

int main(int argc, char** argv) {
    if (argc < 3) {
        std::printf("usage: test_xdb.exe <v4.xdb> <v6.xdb>\n");
        return 1;
    }
    WSADATA wsa{};
    WSAStartup(MAKEWORD(2, 2), &wsa);

    const char* v4[] = {"8.8.8.8", "1.1.1.1", "114.114.114.114", "223.5.5.5", "127.0.0.1"};
    const char* v6[] = {"2001:4860:4860::8888", "2606:4700:4700::1111",
                        "2400:3200::1", "::1"};
    run(argv[1], ip2region::Version::IPv4, v4, 5);
    run(argv[2], ip2region::Version::IPv6, v6, 4);

    WSACleanup();
    return 0;
}
