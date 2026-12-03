// packet_parser.cpp - Layer 2-4 decoding. Every field access is preceded by a
// length check, so truncated or malicious frames cannot cause out-of-bounds
// reads.
#include "packet_parser.h"

#include <cstring>

namespace dpi {

namespace {

constexpr uint16_t kEtherTypeIPv4 = 0x0800;
constexpr uint16_t kEtherTypeVlan = 0x8100;
constexpr uint16_t kEtherTypeQinQ = 0x88A8;
constexpr size_t kEthernetHeaderLen = 14;
constexpr size_t kVlanTagLen = 4;
constexpr size_t kMinIPv4HeaderLen = 20;
constexpr size_t kMinTcpHeaderLen = 20;
constexpr size_t kUdpHeaderLen = 8;

ParseStatus parseIPv4(const uint8_t* data, size_t length, size_t offset, ParsedPacket& out) {
    if (length < offset + kMinIPv4HeaderLen) return ParseStatus::Malformed;
    const uint8_t* ip = data + offset;

    uint8_t version = ip[0] >> 4;
    size_t ihl = static_cast<size_t>(ip[0] & 0x0F) * 4;  // header length incl. options
    if (version != 4 || ihl < kMinIPv4HeaderLen) return ParseStatus::Malformed;

    uint16_t total_length = readU16BE(ip + 2);
    if (total_length < ihl) return ParseStatus::Malformed;
    // The capture may be cut short by the snaplen; never trust total_length
    // beyond what is actually in the buffer.
    size_t available = length - offset;
    size_t ip_end = offset + (total_length <= available ? total_length : available);
    if (ip_end < offset + ihl) return ParseStatus::Malformed;

    uint16_t frag = readU16BE(ip + 6);
    uint16_t frag_offset = frag & 0x1FFF;

    out.ip_total_length = total_length;
    out.ttl = ip[8];
    out.tuple.protocol = ip[9];
    out.tuple.src_ip = readU32BE(ip + 12);
    out.tuple.dst_ip = readU32BE(ip + 16);

    if (frag_offset != 0) return ParseStatus::Fragment;  // no L4 header in this fragment

    size_t l4 = offset + ihl;
    if (out.tuple.protocol == 6) {  // TCP
        if (ip_end < l4 + kMinTcpHeaderLen) return ParseStatus::Malformed;
        const uint8_t* tcp = data + l4;
        size_t data_offset = static_cast<size_t>(tcp[12] >> 4) * 4;  // TCP header incl. options
        if (data_offset < kMinTcpHeaderLen || ip_end < l4 + data_offset) return ParseStatus::Malformed;
        out.tuple.src_port = readU16BE(tcp);
        out.tuple.dst_port = readU16BE(tcp + 2);
        out.tcp_seq = readU32BE(tcp + 4);
        out.tcp_ack = readU32BE(tcp + 8);
        out.tcp_flags = tcp[13];
        out.payload_offset = l4 + data_offset;
        out.payload_length = ip_end - out.payload_offset;
        return ParseStatus::Ok;
    }
    if (out.tuple.protocol == 17) {  // UDP
        if (ip_end < l4 + kUdpHeaderLen) return ParseStatus::Malformed;
        const uint8_t* udp = data + l4;
        out.tuple.src_port = readU16BE(udp);
        out.tuple.dst_port = readU16BE(udp + 2);
        uint16_t udp_len = readU16BE(udp + 4);
        out.payload_offset = l4 + kUdpHeaderLen;
        size_t max_payload = ip_end - out.payload_offset;
        size_t claimed = udp_len >= kUdpHeaderLen ? udp_len - kUdpHeaderLen : 0;
        out.payload_length = claimed < max_payload ? claimed : max_payload;
        return ParseStatus::Ok;
    }
    out.payload_offset = l4;
    out.payload_length = ip_end - l4;
    return ParseStatus::OtherL4;
}

}  // namespace

ParseStatus PacketParser::parse(const uint8_t* data, size_t length, uint32_t link_type, ParsedPacket& out) {
    out = ParsedPacket{};
    if (data == nullptr) return out.status = ParseStatus::Malformed;

    if (link_type == kLinkTypeRaw || link_type == kLinkTypeRawIPv4) {
        if (length < 1 || (data[0] >> 4) != 4) return out.status = ParseStatus::NonIPv4;
        out.ether_type = kEtherTypeIPv4;
        return out.status = parseIPv4(data, length, 0, out);
    }
    if (link_type != kLinkTypeEthernet) return out.status = ParseStatus::NonIPv4;

    if (length < kEthernetHeaderLen) return out.status = ParseStatus::Malformed;
    std::memcpy(out.dst_mac, data, 6);
    std::memcpy(out.src_mac, data + 6, 6);
    size_t offset = 12;
    uint16_t ether_type = readU16BE(data + offset);
    offset += 2;

    // Skip up to two 802.1Q / 802.1ad VLAN tags.
    for (int tags = 0; tags < 2 && (ether_type == kEtherTypeVlan || ether_type == kEtherTypeQinQ); ++tags) {
        if (length < offset + kVlanTagLen) return out.status = ParseStatus::Malformed;
        out.has_vlan = true;
        out.vlan_id = readU16BE(data + offset) & 0x0FFF;
        ether_type = readU16BE(data + offset + 2);
        offset += kVlanTagLen;
    }
    out.ether_type = ether_type;
    if (ether_type != kEtherTypeIPv4) return out.status = ParseStatus::NonIPv4;
    return out.status = parseIPv4(data, length, offset, out);
}

}  // namespace dpi
