// packet_parser.h - Bounds-checked decoding of Ethernet, IPv4, TCP and UDP.
#pragma once

#include <cstddef>
#include <cstdint>

#include "types.h"

namespace dpi {

// Link-layer types from the pcap global header that we can decode.
constexpr uint32_t kLinkTypeEthernet = 1;
constexpr uint32_t kLinkTypeRawIPv4 = 228;
constexpr uint32_t kLinkTypeRaw = 101;

// TCP flag bits.
constexpr uint8_t kTcpFin = 0x01;
constexpr uint8_t kTcpSyn = 0x02;
constexpr uint8_t kTcpRst = 0x04;
constexpr uint8_t kTcpPsh = 0x08;
constexpr uint8_t kTcpAck = 0x10;

enum class ParseStatus : uint8_t {
    Ok,            // IPv4 + TCP/UDP fully decoded
    NonIPv4,       // ARP, IPv6, ... (forwarded untouched)
    OtherL4,       // IPv4 but not TCP/UDP, e.g. ICMP
    Fragment,      // non-first IPv4 fragment: no transport header present
    Malformed,     // truncated or inconsistent header lengths
};

struct ParsedPacket {
    ParseStatus status = ParseStatus::Malformed;

    // Layer 2 (Ethernet)
    uint8_t src_mac[6] = {};
    uint8_t dst_mac[6] = {};
    uint16_t ether_type = 0;
    bool has_vlan = false;
    uint16_t vlan_id = 0;

    // Layer 3 (IPv4)
    uint8_t ttl = 0;
    uint16_t ip_total_length = 0;

    // Layer 4 (TCP / UDP) + five-tuple
    FiveTuple tuple;
    uint32_t tcp_seq = 0;
    uint32_t tcp_ack = 0;
    uint8_t tcp_flags = 0;

    // Application payload: offset/length inside the raw frame. Ethernet
    // padding is excluded because the length comes from the IP header.
    size_t payload_offset = 0;
    size_t payload_length = 0;

    bool isTcp() const { return tuple.protocol == 6; }
    bool isUdp() const { return tuple.protocol == 17; }
    bool hasTransport() const { return status == ParseStatus::Ok; }
};

class PacketParser {
public:
    // Decodes one frame. Never reads outside [data, data + length).
    static ParseStatus parse(const uint8_t* data, size_t length, uint32_t link_type, ParsedPacket& out);
};

}  // namespace dpi
