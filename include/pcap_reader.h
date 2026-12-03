// pcap_reader.h - Reading and writing classic libpcap capture files.
//
// Supports all four classic pcap variants (little/big endian, microsecond/
// nanosecond timestamps). pcapng (Wireshark's default "Save" format) is
// detected and rejected with a clear message.
#pragma once

#include <cstdint>
#include <fstream>
#include <string>
#include <vector>

namespace dpi {

// On-disk layout of the 24-byte global header.
struct PcapGlobalHeader {
    uint32_t magic_number = 0;   // 0xa1b2c3d4 (usec) or 0xa1b23c4d (nsec)
    uint16_t version_major = 2;
    uint16_t version_minor = 4;
    int32_t thiszone = 0;        // GMT offset, always 0 in practice
    uint32_t sigfigs = 0;        // timestamp accuracy, always 0 in practice
    uint32_t snaplen = 65535;    // max bytes saved per packet
    uint32_t network = 1;        // link-layer type, 1 = Ethernet
};
static_assert(sizeof(PcapGlobalHeader) == 24, "pcap global header must be 24 bytes");

// On-disk layout of the 16-byte per-packet header.
struct PcapPacketHeader {
    uint32_t ts_sec = 0;
    uint32_t ts_frac = 0;   // microseconds or nanoseconds (see PcapReader::nanosecond())
    uint32_t incl_len = 0;  // bytes stored in the file
    uint32_t orig_len = 0;  // bytes on the wire
};
static_assert(sizeof(PcapPacketHeader) == 16, "pcap packet header must be 16 bytes");

struct RawPacket {
    PcapPacketHeader header;
    std::vector<uint8_t> data;
};

class PcapReader {
public:
    // Opens the file and validates the global header. On failure returns
    // false and error() describes the problem.
    bool open(const std::string& path);
    // Reads the next packet. Returns false at end of file or on a corrupt
    // record (check error() to tell them apart: empty means clean EOF).
    bool readNextPacket(RawPacket& out);
    void close();

    const PcapGlobalHeader& globalHeader() const { return header_; }
    uint32_t linkType() const { return header_.network; }
    bool nanosecond() const { return nanosecond_; }
    const std::string& error() const { return error_; }

private:
    std::ifstream file_;
    PcapGlobalHeader header_;
    bool swapped_ = false;     // file written on a machine with the other byte order
    bool nanosecond_ = false;
    std::string error_;
};

class PcapWriter {
public:
    // Writes a global header copying link type, snaplen and timestamp
    // resolution from the input file.
    bool open(const std::string& path, uint32_t link_type, uint32_t snaplen, bool nanosecond);
    bool writePacket(const PcapPacketHeader& header, const uint8_t* data);
    void close();

private:
    std::ofstream file_;
    std::vector<char> buffer_;
};

}  // namespace dpi
