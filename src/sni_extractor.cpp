// sni_extractor.cpp - Deep packet inspection of application payloads.
//
// Every read goes through ByteReader, which refuses to step past the end of
// the buffer. This is the main fix over the original version, which indexed
// the payload with unchecked offsets and could read out of bounds on a
// truncated or crafted packet.
#include "sni_extractor.h"

#include <cctype>
#include <cstring>
#include <vector>

#include "types.h"

namespace dpi {

namespace {

constexpr size_t kMaxHostLen = 253;  // DNS limit for a full hostname

class ByteReader {
public:
    ByteReader(const uint8_t* data, size_t length) : data_(data), length_(length) {}

    size_t remaining() const { return length_ - pos_; }
    size_t position() const { return pos_; }
    const uint8_t* current() const { return data_ + pos_; }

    bool skip(size_t n) {
        if (remaining() < n) return false;
        pos_ += n;
        return true;
    }
    bool u8(uint8_t& v) {
        if (remaining() < 1) return false;
        v = data_[pos_++];
        return true;
    }
    bool u16(uint16_t& v) {
        if (remaining() < 2) return false;
        v = readU16BE(data_ + pos_);
        pos_ += 2;
        return true;
    }
    bool u24(uint32_t& v) {
        if (remaining() < 3) return false;
        v = readU24BE(data_ + pos_);
        pos_ += 3;
        return true;
    }

private:
    const uint8_t* data_;
    size_t length_;
    size_t pos_ = 0;
};

bool isValidHostname(const std::string& h) {
    if (h.empty() || h.size() > kMaxHostLen) return false;
    for (unsigned char c : h) {
        if (!(std::isalnum(c) || c == '-' || c == '.' || c == '_')) return false;
    }
    return true;
}

// Parses the body of a Client Hello handshake message (after the 4-byte
// handshake header) and looks for the server_name extension.
ExtractResult parseClientHelloBody(const uint8_t* body, size_t len, std::string& host) {
    ByteReader r(body, len);
    uint8_t session_len = 0, comp_len = 0;
    uint16_t cipher_len = 0, ext_total = 0;

    if (!r.skip(2 + 32)) return ExtractResult::NotMatched;            // client_version + random
    if (!r.u8(session_len) || !r.skip(session_len)) return ExtractResult::NotMatched;
    if (!r.u16(cipher_len) || !r.skip(cipher_len)) return ExtractResult::NotMatched;
    if (!r.u8(comp_len) || !r.skip(comp_len)) return ExtractResult::NotMatched;
    if (r.remaining() == 0) return ExtractResult::NoHost;              // no extensions at all
    if (!r.u16(ext_total) || ext_total > r.remaining()) return ExtractResult::NotMatched;

    ByteReader ext(r.current(), ext_total);
    while (ext.remaining() >= 4) {
        uint16_t type = 0, ext_len = 0;
        ext.u16(type);
        ext.u16(ext_len);
        if (ext_len > ext.remaining()) return ExtractResult::NotMatched;
        if (type != 0x0000) {  // not server_name
            ext.skip(ext_len);
            continue;
        }
        // server_name extension: list_len(2) then entries of
        // name_type(1) + name_len(2) + name
        ByteReader sni(ext.current(), ext_len);
        uint16_t list_len = 0;
        if (!sni.u16(list_len) || list_len > sni.remaining()) return ExtractResult::NotMatched;
        ByteReader list(sni.current(), list_len);
        while (list.remaining() >= 3) {
            uint8_t name_type = 0;
            uint16_t name_len = 0;
            list.u8(name_type);
            list.u16(name_len);
            if (name_len > list.remaining()) return ExtractResult::NotMatched;
            if (name_type == 0) {  // host_name
                std::string name(reinterpret_cast<const char*>(list.current()), name_len);
                if (!isValidHostname(name)) return ExtractResult::NotMatched;
                host = toLower(name);
                return ExtractResult::Found;
            }
            list.skip(name_len);
        }
        return ExtractResult::NoHost;
    }
    return ExtractResult::NoHost;
}

}  // namespace

ExtractResult extractTlsSni(const uint8_t* data, size_t length, std::string& host) {
    if (data == nullptr || length < 1) return ExtractResult::Incomplete;
    // TLS record header: content_type(1) = 22 handshake, version(2) = 3.x, length(2)
    if (data[0] != 0x16) return ExtractResult::NotMatched;
    if (length >= 2 && data[1] != 0x03) return ExtractResult::NotMatched;
    if (length >= 6 && data[5] != 0x01) return ExtractResult::NotMatched;  // not a Client Hello

    // Concatenate the handshake bytes of consecutive records until the whole
    // Client Hello message is available.
    std::vector<uint8_t> handshake;
    ByteReader r(data, length);
    size_t needed = 0;  // handshake header (4) + body, known after 4 bytes
    while (true) {
        uint8_t type = 0, major = 0, minor = 0;
        uint16_t rec_len = 0;
        if (!r.u8(type) || !r.u8(major) || !r.u8(minor) || !r.u16(rec_len)) return ExtractResult::Incomplete;
        if (type != 0x16 || major != 0x03 || rec_len == 0 || rec_len > 16384 + 2048)
            return ExtractResult::NotMatched;
        size_t take = rec_len <= r.remaining() ? rec_len : r.remaining();
        handshake.insert(handshake.end(), r.current(), r.current() + take);
        r.skip(take);

        if (needed == 0 && handshake.size() >= 4) {
            if (handshake[0] != 0x01) return ExtractResult::NotMatched;
            needed = 4 + readU24BE(handshake.data() + 1);
            if (needed > 64 * 1024) return ExtractResult::NotMatched;  // absurd Client Hello
        }
        if (needed != 0 && handshake.size() >= needed) break;
        if (take < rec_len || r.remaining() == 0) return ExtractResult::Incomplete;
    }
    return parseClientHelloBody(handshake.data() + 4, needed - 4, host);
}

ExtractResult extractHttpHost(const uint8_t* data, size_t length, std::string& host) {
    static const char* const kMethods[] = {"GET ", "POST ", "PUT ", "HEAD ", "DELETE ",
                                           "OPTIONS ", "PATCH ", "CONNECT ", "TRACE "};
    if (data == nullptr || length == 0) return ExtractResult::Incomplete;

    bool method_match = false, could_match = false;
    for (const char* m : kMethods) {
        size_t mlen = std::strlen(m);
        size_t n = length < mlen ? length : mlen;
        if (std::memcmp(data, m, n) == 0) {
            if (length >= mlen) method_match = true;
            else could_match = true;
        }
    }
    if (!method_match) return could_match ? ExtractResult::Incomplete : ExtractResult::NotMatched;

    // Walk header lines looking for "Host:" (case-insensitive).
    const char* p = reinterpret_cast<const char*>(data);
    size_t line_start = 0;
    while (line_start < length) {
        const void* nl = std::memchr(p + line_start, '\n', length - line_start);
        if (nl == nullptr) return ExtractResult::Incomplete;
        size_t line_end = static_cast<size_t>(static_cast<const char*>(nl) - p);
        size_t content_end = (line_end > line_start && p[line_end - 1] == '\r') ? line_end - 1 : line_end;
        if (content_end == line_start) return ExtractResult::NoHost;  // blank line: end of headers

        if (content_end - line_start >= 5 && std::tolower(static_cast<unsigned char>(p[line_start])) == 'h' &&
            toLower(std::string(p + line_start, 5)) == "host:") {
            size_t v = line_start + 5;
            while (v < content_end && (p[v] == ' ' || p[v] == '\t')) ++v;
            size_t e = content_end;
            while (e > v && (p[e - 1] == ' ' || p[e - 1] == '\t')) --e;
            std::string value(p + v, e - v);
            if (!value.empty() && value[0] != '[') {  // strip ":port" (not for IPv6 literals)
                size_t colon = value.find(':');
                if (colon != std::string::npos) value.resize(colon);
            }
            if (!isValidHostname(value)) return ExtractResult::NoHost;
            host = toLower(value);
            return ExtractResult::Found;
        }
        line_start = line_end + 1;
    }
    return ExtractResult::Incomplete;
}

ExtractResult extractDnsQuery(const uint8_t* data, size_t length, std::string& host) {
    ByteReader r(data, length);
    uint16_t id = 0, flags = 0, qdcount = 0;
    if (!r.u16(id) || !r.u16(flags) || !r.u16(qdcount) || !r.skip(6)) return ExtractResult::NotMatched;
    if (((flags >> 11) & 0x0F) != 0) return ExtractResult::NotMatched;  // opcode must be QUERY
    if (qdcount == 0) return ExtractResult::NoHost;

    std::string name;
    while (true) {
        uint8_t label_len = 0;
        if (!r.u8(label_len)) return ExtractResult::NotMatched;
        if (label_len == 0) break;
        if ((label_len & 0xC0) != 0 || label_len > 63) return ExtractResult::NotMatched;  // no pointers in question
        if (r.remaining() < label_len) return ExtractResult::NotMatched;
        if (!name.empty()) name += '.';
        name.append(reinterpret_cast<const char*>(r.current()), label_len);
        r.skip(label_len);
        if (name.size() > kMaxHostLen) return ExtractResult::NotMatched;
    }
    if (!r.skip(4)) return ExtractResult::NotMatched;  // qtype + qclass
    if (!isValidHostname(name)) return ExtractResult::NoHost;
    host = toLower(name);
    return ExtractResult::Found;
}

bool isQuicInitial(const uint8_t* data, size_t length) {
    // Long header: bit7 = 1 (long), bit6 = 1 (fixed bit). Packet type in bits 5-4.
    if (data == nullptr || length < 1200) return false;  // client Initials are padded to >= 1200 bytes
    uint8_t first = data[0];
    if ((first & 0xC0) != 0xC0) return false;
    uint32_t version = readU32BE(data + 1);
    uint8_t type = (first >> 4) & 0x03;
    if (version == 0x00000001) return type == 0;     // QUIC v1: Initial = 0
    if (version == 0x6b3343cf) return type == 1;     // QUIC v2: Initial = 1
    return false;
}

}  // namespace dpi
