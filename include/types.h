// types.h - Core data structures shared by every component of the DPI engine.
#pragma once

#include <cstddef>
#include <cstdint>
#include <string>

namespace dpi {

// ---------------------------------------------------------------------------
// Application classification
// ---------------------------------------------------------------------------
enum class AppType : uint8_t {
    Unknown = 0,
    HTTP,
    HTTPS,
    DNS,
    QUIC,
    Google,
    YouTube,
    Facebook,
    Instagram,
    WhatsApp,
    Twitter,
    Amazon,
    Netflix,
    GitHub,
    Discord,
    Zoom,
    Telegram,
    TikTok,
    Spotify,
    Cloudflare,
    Microsoft,
    Apple,
    Count  // number of entries, keep last
};

constexpr size_t kAppTypeCount = static_cast<size_t>(AppType::Count);

const char* appTypeToString(AppType app);

// Case-insensitive lookup ("youtube", "YouTube", "x" -> Twitter, ...).
bool appTypeFromString(const std::string& name, AppType& out);

// Comma-separated list of every application name, for error/help messages.
std::string allAppNames();

// Maps a hostname (TLS SNI, HTTP Host, DNS query) to an application using
// domain-suffix matching on label boundaries, e.g. "rr3.googlevideo.com" ->
// YouTube, while "notyoutube.com" is NOT matched.
AppType hostToAppType(const std::string& host);

// ---------------------------------------------------------------------------
// Five-tuple: identifies one direction of a connection.
// ---------------------------------------------------------------------------
struct FiveTuple {
    uint32_t src_ip = 0;   // host byte order
    uint32_t dst_ip = 0;
    uint16_t src_port = 0;
    uint16_t dst_port = 0;
    uint8_t protocol = 0;  // 6 = TCP, 17 = UDP

    bool operator==(const FiveTuple& o) const {
        return src_ip == o.src_ip && dst_ip == o.dst_ip && src_port == o.src_port &&
               dst_port == o.dst_port && protocol == o.protocol;
    }

    // Direction-independent key: client->server and server->client packets
    // of the same connection produce the SAME normalized tuple, so both
    // directions share one flow entry and are routed to the same thread.
    FiveTuple normalized() const;

    // The same connection seen from the other side.
    FiveTuple reversed() const {
        FiveTuple r;
        r.src_ip = dst_ip;
        r.dst_ip = src_ip;
        r.src_port = dst_port;
        r.dst_port = src_port;
        r.protocol = protocol;
        return r;
    }

    std::string toString() const;
};

// Symmetric hash: hash(t) == hash(t.reversed()). Used both for the flow
// tables and for load balancing, so a connection always lands on one thread.
uint64_t flowHash(const FiveTuple& t);

struct FiveTupleHash {
    size_t operator()(const FiveTuple& t) const { return static_cast<size_t>(flowHash(t)); }
};

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------
std::string ipToString(uint32_t ip);                    // host order -> "a.b.c.d"
bool parseIPv4(const std::string& text, uint32_t& out);  // "a.b.c.d" -> host order
std::string toLower(std::string s);
const char* protocolName(uint8_t proto);

// Returns true when `host` matches `pattern`:
//   pattern with a dot ("tiktok.com")  -> exact match or any subdomain
//                                         ("www.tiktok.com"), but NOT
//                                         "nottiktok.com"
//   pattern without a dot ("facebook") -> any whole label equals it
//                                         ("www.facebook.com", "facebook.net")
// Matching is case-insensitive and ignores a trailing dot.
bool domainMatches(const std::string& host, const std::string& pattern);

// Big-endian readers. They copy bytes instead of casting pointers, which
// avoids unaligned access / strict-aliasing undefined behaviour.
inline uint16_t readU16BE(const uint8_t* p) {
    return static_cast<uint16_t>((p[0] << 8) | p[1]);
}
inline uint32_t readU24BE(const uint8_t* p) {
    return (static_cast<uint32_t>(p[0]) << 16) | (static_cast<uint32_t>(p[1]) << 8) | p[2];
}
inline uint32_t readU32BE(const uint8_t* p) {
    return (static_cast<uint32_t>(p[0]) << 24) | (static_cast<uint32_t>(p[1]) << 16) |
           (static_cast<uint32_t>(p[2]) << 8) | p[3];
}

}  // namespace dpi
