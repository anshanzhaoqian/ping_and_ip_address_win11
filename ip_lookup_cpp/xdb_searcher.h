// xdb_searcher.h -- C++ port of the official ip2region 3.0 searcher
// Supports IPv4 and IPv6 xdb databases (structure version 2.0 / 3.0).
#pragma once

#include <cstdint>
#include <cstddef>
#include <cstring>
#include <string>

namespace ip2region {

enum class Version { IPv4, IPv6 };

static const size_t kHeaderInfoLength = 256;
static const size_t kVectorIndexSize  = 8;
static const size_t kVectorIndexCols  = 256;

inline uint16_t le16(const uint8_t* p) {
    return static_cast<uint16_t>(p[0]) | (static_cast<uint16_t>(p[1]) << 8);
}

inline uint32_t le32(const uint8_t* p) {
    return static_cast<uint32_t>(p[0])       | (static_cast<uint32_t>(p[1]) << 8) |
           (static_cast<uint32_t>(p[2]) << 16) | (static_cast<uint32_t>(p[3]) << 24);
}

struct Header {
    uint16_t version = 0;
    uint16_t indexPolicy = 0;
    uint32_t createdAt = 0;
    uint32_t startIndexPtr = 0;
    uint32_t endIndexPtr = 0;
    uint16_t ipVersion = 0;
    uint16_t runtimePtrBytes = 0;
};

// Same validation as util.verify_from_file() in the Python binding.
inline bool parseHeader(const uint8_t* data, size_t size, Header& h, std::string& err) {
    if (size < kHeaderInfoLength) {
        err = "xdb file is too small";
        return false;
    }
    h.version         = le16(data + 0);
    h.indexPolicy     = le16(data + 2);
    h.createdAt       = le32(data + 4);
    h.startIndexPtr   = le32(data + 8);
    h.endIndexPtr     = le32(data + 12);
    h.ipVersion       = le16(data + 16);
    h.runtimePtrBytes = le16(data + 18);

    unsigned ptrBytes = 0;
    if (h.version == 2) {
        ptrBytes = 4;                       // xdb 2.0, IPv4 only
    } else if (h.version == 3) {
        ptrBytes = h.runtimePtrBytes;
    } else {
        err = "invalid xdb structure version " + std::to_string(h.version);
        return false;
    }
    uint64_t maxPtr = (ptrBytes >= 8) ? UINT64_MAX : ((1ULL << (ptrBytes * 8)) - 1);
    if (static_cast<uint64_t>(size) > maxPtr) {
        err = "xdb file exceeds maximum supported bytes: " + std::to_string(maxPtr);
        return false;
    }
    return true;
}

inline Version versionFromHeader(const Header& h, bool& ok) {
    ok = true;
    if (h.version < 3) return Version::IPv4;
    if (h.ipVersion == 4) return Version::IPv4;
    if (h.ipVersion == 6) return Version::IPv6;
    ok = false;
    return Version::IPv4;
}

class Searcher {
public:
    Searcher(const uint8_t* data, size_t size, Version version)
        : data_(data), size_(size), version_(version),
          ipBytes_(version == Version::IPv6 ? 16u : 4u) {}

    // ip: network byte order (big endian) bytes, 4 for IPv4 / 16 for IPv6.
    // Returns UTF-8 region string, empty when not found.
    std::string search(const uint8_t* ip) const {
        const size_t n = ipBytes_;
        const bool v6 = (version_ == Version::IPv6);

        // minimum: header + vector index
        if (size_ < kHeaderInfoLength + 256 * 256 * kVectorIndexSize) return std::string();
        if (data_[0] < 2 || data_[0] > 3) return std::string();

        const size_t idx = static_cast<size_t>(ip[0]) * kVectorIndexCols * kVectorIndexSize +
                           static_cast<size_t>(ip[1]) * kVectorIndexSize;
        const uint8_t* vp = data_ + kHeaderInfoLength + idx;
        const uint32_t sPtr = le32(vp);
        const uint32_t ePtr = le32(vp + 4);
        if (sPtr == 0 || ePtr == 0) return std::string();

        const size_t itemSize = v6 ? 38 : 14;   // 2*ip bytes + 2 (len) + 4 (ptr)
        if (ePtr < sPtr) return std::string();
        const size_t total = static_cast<size_t>(ePtr - sPtr) / itemSize;

        int64_t low = 0, high = static_cast<int64_t>(total);
        uint32_t dLen = 0, dPtr = 0;

        while (low <= high) {
            const int64_t mid = (low + high) >> 1;
            const size_t ptr = static_cast<size_t>(sPtr) + static_cast<size_t>(mid) * itemSize;
            if (ptr > size_ || itemSize > size_ - ptr) break;

            const uint8_t* p = data_ + ptr;
            const int cmpStart = compare(ip, p, n, v6);
            if (cmpStart < 0) {
                high = mid - 1;
            } else if (compare(ip, p + n, n, v6) > 0) {
                low = mid + 1;
            } else {
                dLen = le16(p + 2 * n);
                dPtr = le32(p + 2 * n + 2);
                break;
            }
        }

        if (dLen == 0 || dPtr > size_ || dLen > size_ - dPtr) return std::string();
        return std::string(reinterpret_cast<const char*>(data_ + dPtr), dLen);
    }

private:
    // IPv4 index stores the address in little-endian order for compatibility
    // with the legacy encoder, so bytes must be compared in reverse.
    static int compare(const uint8_t* a, const uint8_t* b, size_t n, bool v6) {
        if (v6) {
            const int c = std::memcmp(a, b, n);
            return (c > 0) - (c < 0);
        }
        for (size_t i = 0; i < n; ++i) {
            const uint8_t x = a[i], y = b[n - 1 - i];
            if (x < y) return -1;
            if (x > y) return 1;
        }
        return 0;
    }

    const uint8_t* data_;
    size_t size_;
    Version version_;
    size_t ipBytes_;
};

} // namespace ip2region
