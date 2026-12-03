// sni_extractor.h - Application-layer inspection: TLS SNI, HTTP Host, DNS
// query name and QUIC Initial detection. All parsers are bounds-checked and
// safe to run on untrusted, truncated or malformed payloads.
#pragma once

#include <cstddef>
#include <cstdint>
#include <string>

namespace dpi {

enum class ExtractResult : uint8_t {
    Found,       // hostname extracted into `host`
    NoHost,      // valid message of this protocol, but it carries no hostname
    Incomplete,  // looks like this protocol but more bytes are needed
                 // (e.g. a Client Hello split across TCP segments)
    NotMatched,  // not this protocol
};

// TLS Client Hello -> Server Name Indication. Handles a Client Hello that
// spans several TLS records; returns Incomplete if the buffer ends early.
ExtractResult extractTlsSni(const uint8_t* data, size_t length, std::string& host);

// HTTP/1.x request -> Host header (port stripped).
ExtractResult extractHttpHost(const uint8_t* data, size_t length, std::string& host);

// DNS query -> first question name.
ExtractResult extractDnsQuery(const uint8_t* data, size_t length, std::string& host);

// True for a QUIC v1/v2 long-header Initial packet. (The SNI inside QUIC is
// encrypted with keys derived from the connection ID; decrypting it is left
// as future work, so QUIC flows are classified as "QUIC".)
bool isQuicInitial(const uint8_t* data, size_t length);

}  // namespace dpi
