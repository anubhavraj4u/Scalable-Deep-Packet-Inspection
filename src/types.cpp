// types.cpp - Application signatures, five-tuple helpers, domain matching.
#include "types.h"

#include <algorithm>
#include <cctype>
#include <cstdio>
#include <sstream>
#include <tuple>

namespace dpi {

namespace {

const char* const kAppNames[kAppTypeCount] = {
    "Unknown",  "HTTP",    "HTTPS",   "DNS",     "QUIC",       "Google",    "YouTube",   "Facebook",
    "Instagram", "WhatsApp", "Twitter", "Amazon",  "Netflix",    "GitHub",    "Discord",   "Zoom",
    "Telegram", "TikTok",  "Spotify", "Cloudflare", "Microsoft", "Apple",
};

struct Signature {
    const char* domain;  // matched as a suffix on a label boundary
    AppType app;
};

// Order matters only where one domain is a suffix of another; more specific
// services are listed before generic ones (YouTube before Google).
const Signature kSignatures[] = {
    {"youtube.com", AppType::YouTube},       {"youtu.be", AppType::YouTube},
    {"googlevideo.com", AppType::YouTube},   {"ytimg.com", AppType::YouTube},
    {"youtube-nocookie.com", AppType::YouTube},

    {"google.com", AppType::Google},         {"google.co.in", AppType::Google},
    {"googleapis.com", AppType::Google},     {"gstatic.com", AppType::Google},
    {"gmail.com", AppType::Google},          {"googleusercontent.com", AppType::Google},

    {"facebook.com", AppType::Facebook},     {"fbcdn.net", AppType::Facebook},
    {"fb.com", AppType::Facebook},           {"messenger.com", AppType::Facebook},
    {"facebook.net", AppType::Facebook},

    {"instagram.com", AppType::Instagram},   {"cdninstagram.com", AppType::Instagram},
    {"whatsapp.com", AppType::WhatsApp},     {"whatsapp.net", AppType::WhatsApp},

    {"twitter.com", AppType::Twitter},       {"x.com", AppType::Twitter},
    {"twimg.com", AppType::Twitter},         {"t.co", AppType::Twitter},

    {"amazon.com", AppType::Amazon},         {"amazon.in", AppType::Amazon},
    {"media-amazon.com", AppType::Amazon},

    {"netflix.com", AppType::Netflix},       {"nflxvideo.net", AppType::Netflix},
    {"nflximg.net", AppType::Netflix},       {"nflxext.com", AppType::Netflix},

    {"github.com", AppType::GitHub},         {"githubusercontent.com", AppType::GitHub},
    {"github.io", AppType::GitHub},

    {"discord.com", AppType::Discord},       {"discord.gg", AppType::Discord},
    {"discordapp.com", AppType::Discord},    {"discordapp.net", AppType::Discord},

    {"zoom.us", AppType::Zoom},              {"zoom.com", AppType::Zoom},
    {"telegram.org", AppType::Telegram},     {"t.me", AppType::Telegram},

    {"tiktok.com", AppType::TikTok},         {"tiktokcdn.com", AppType::TikTok},
    {"tiktokv.com", AppType::TikTok},

    {"spotify.com", AppType::Spotify},       {"scdn.co", AppType::Spotify},
    {"spotifycdn.com", AppType::Spotify},

    {"cloudflare.com", AppType::Cloudflare},
    {"microsoft.com", AppType::Microsoft},   {"live.com", AppType::Microsoft},
    {"office.com", AppType::Microsoft},      {"bing.com", AppType::Microsoft},
    {"apple.com", AppType::Apple},           {"icloud.com", AppType::Apple},
    {"mzstatic.com", AppType::Apple},
};

std::string stripTrailingDot(std::string s) {
    while (!s.empty() && s.back() == '.') s.pop_back();
    return s;
}

// splitmix64 finalizer: cheap, well-distributed 64-bit mixing.
uint64_t mix64(uint64_t x) {
    x += 0x9e3779b97f4a7c15ULL;
    x = (x ^ (x >> 30)) * 0xbf58476d1ce4e5b9ULL;
    x = (x ^ (x >> 27)) * 0x94d049bb133111ebULL;
    return x ^ (x >> 31);
}

}  // namespace

const char* appTypeToString(AppType app) {
    size_t i = static_cast<size_t>(app);
    return i < kAppTypeCount ? kAppNames[i] : "Invalid";
}

bool appTypeFromString(const std::string& name, AppType& out) {
    std::string n = toLower(name);
    if (n == "x") n = "twitter";
    for (size_t i = 0; i < kAppTypeCount; ++i) {
        if (toLower(kAppNames[i]) == n) {
            out = static_cast<AppType>(i);
            return true;
        }
    }
    return false;
}

std::string allAppNames() {
    std::string s;
    for (size_t i = 1; i < kAppTypeCount; ++i) {
        if (!s.empty()) s += ", ";
        s += kAppNames[i];
    }
    return s;
}

AppType hostToAppType(const std::string& host) {
    if (host.empty()) return AppType::Unknown;
    for (const auto& sig : kSignatures) {
        if (domainMatches(host, sig.domain)) return sig.app;
    }
    return AppType::Unknown;
}

FiveTuple FiveTuple::normalized() const {
    // Order the two endpoints so (A -> B) and (B -> A) give the same key.
    if (std::tie(src_ip, src_port) <= std::tie(dst_ip, dst_port)) return *this;
    return reversed();
}

std::string FiveTuple::toString() const {
    std::ostringstream os;
    os << ipToString(src_ip) << ':' << src_port << " -> " << ipToString(dst_ip) << ':' << dst_port
       << ' ' << protocolName(protocol);
    return os.str();
}

uint64_t flowHash(const FiveTuple& t) {
    FiveTuple n = t.normalized();
    uint64_t h = mix64((static_cast<uint64_t>(n.src_ip) << 32) | n.dst_ip);
    h = mix64(h ^ ((static_cast<uint64_t>(n.src_port) << 24) | (static_cast<uint64_t>(n.dst_port) << 8) |
                   n.protocol));
    return h;
}

std::string ipToString(uint32_t ip) {
    char buf[16];
    std::snprintf(buf, sizeof(buf), "%u.%u.%u.%u", (ip >> 24) & 0xFF, (ip >> 16) & 0xFF, (ip >> 8) & 0xFF,
                  ip & 0xFF);
    return buf;
}

bool parseIPv4(const std::string& text, uint32_t& out) {
    uint32_t result = 0;
    int octets = 0;
    size_t i = 0;
    while (octets < 4) {
        if (i >= text.size() || !std::isdigit(static_cast<unsigned char>(text[i]))) return false;
        uint32_t value = 0;
        size_t digits = 0;
        while (i < text.size() && std::isdigit(static_cast<unsigned char>(text[i]))) {
            value = value * 10 + static_cast<uint32_t>(text[i] - '0');
            if (++digits > 3 || value > 255) return false;
            ++i;
        }
        result = (result << 8) | value;
        ++octets;
        if (octets < 4) {
            if (i >= text.size() || text[i] != '.') return false;
            ++i;
        }
    }
    if (i != text.size()) return false;
    out = result;
    return true;
}

std::string toLower(std::string s) {
    std::transform(s.begin(), s.end(), s.begin(),
                   [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
    return s;
}

const char* protocolName(uint8_t proto) {
    switch (proto) {
        case 6: return "TCP";
        case 17: return "UDP";
        case 1: return "ICMP";
        default: return "OTHER";
    }
}

bool domainMatches(const std::string& host_in, const std::string& pattern_in) {
    std::string host = stripTrailingDot(toLower(host_in));
    std::string pat = stripTrailingDot(toLower(pattern_in));
    if (pat.rfind("*.", 0) == 0) pat.erase(0, 2);
    while (!pat.empty() && pat.front() == '.') pat.erase(0, 1);
    if (host.empty() || pat.empty()) return false;

    if (pat.find('.') == std::string::npos) {
        // Keyword: must equal one whole label of the hostname.
        size_t start = 0;
        while (start <= host.size()) {
            size_t end = host.find('.', start);
            if (end == std::string::npos) end = host.size();
            if (host.compare(start, end - start, pat) == 0 && end - start == pat.size()) return true;
            start = end + 1;
        }
        return false;
    }

    if (host == pat) return true;
    return host.size() > pat.size() && host.compare(host.size() - pat.size(), pat.size(), pat) == 0 &&
           host[host.size() - pat.size() - 1] == '.';
}

}  // namespace dpi
