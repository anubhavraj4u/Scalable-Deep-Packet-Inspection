// pcap_reader.cpp - Classic pcap reading/writing with full validation.
#include "pcap_reader.h"

#include <cstdio>

namespace dpi {

namespace {

constexpr uint32_t kMagicUsec = 0xa1b2c3d4;
constexpr uint32_t kMagicNsec = 0xa1b23c4d;
constexpr uint32_t kMagicUsecSwapped = 0xd4c3b2a1;
constexpr uint32_t kMagicNsecSwapped = 0x4d3cb2a1;
constexpr uint32_t kMagicPcapng = 0x0a0d0d0a;
// Largest packet we accept even if the file claims a bigger snaplen; stops a
// corrupt length field from triggering a multi-gigabyte allocation.
constexpr uint32_t kMaxPacketSize = 262144;

uint32_t bswap32(uint32_t v) {
    return ((v & 0xFF) << 24) | ((v & 0xFF00) << 8) | ((v >> 8) & 0xFF00) | (v >> 24);
}
uint16_t bswap16(uint16_t v) { return static_cast<uint16_t>((v << 8) | (v >> 8)); }

std::string hex32(uint32_t v) {
    char buf[16];
    std::snprintf(buf, sizeof(buf), "0x%08x", v);
    return buf;
}

}  // namespace

bool PcapReader::open(const std::string& path) {
    close();
    error_.clear();
    file_.open(path, std::ios::binary);
    if (!file_) {
        error_ = "could not open file: " + path;
        return false;
    }
    if (!file_.read(reinterpret_cast<char*>(&header_), sizeof(header_))) {
        error_ = "file too short to contain a pcap global header";
        return false;
    }

    switch (header_.magic_number) {
        case kMagicUsec: swapped_ = false; nanosecond_ = false; break;
        case kMagicNsec: swapped_ = false; nanosecond_ = true; break;
        case kMagicUsecSwapped: swapped_ = true; nanosecond_ = false; break;
        case kMagicNsecSwapped: swapped_ = true; nanosecond_ = true; break;
        case kMagicPcapng:
            error_ = "this is a pcapng file; convert it first with: editcap -F pcap in.pcapng out.pcap";
            return false;
        default:
            error_ = "invalid pcap magic number " + hex32(header_.magic_number);
            return false;
    }

    if (swapped_) {
        header_.version_major = bswap16(header_.version_major);
        header_.version_minor = bswap16(header_.version_minor);
        header_.thiszone = static_cast<int32_t>(bswap32(static_cast<uint32_t>(header_.thiszone)));
        header_.sigfigs = bswap32(header_.sigfigs);
        header_.snaplen = bswap32(header_.snaplen);
        header_.network = bswap32(header_.network);
    }
    if (header_.version_major != 2) {
        error_ = "unsupported pcap version " + std::to_string(header_.version_major);
        return false;
    }
    return true;
}

bool PcapReader::readNextPacket(RawPacket& out) {
    if (!file_.is_open()) return false;
    PcapPacketHeader h;
    file_.read(reinterpret_cast<char*>(&h), sizeof(h));
    if (file_.gcount() == 0) return false;  // clean end of file
    if (file_.gcount() != static_cast<std::streamsize>(sizeof(h))) {
        error_ = "truncated packet header at end of file";
        return false;
    }
    if (swapped_) {
        h.ts_sec = bswap32(h.ts_sec);
        h.ts_frac = bswap32(h.ts_frac);
        h.incl_len = bswap32(h.incl_len);
        h.orig_len = bswap32(h.orig_len);
    }
    if (h.incl_len > kMaxPacketSize) {
        error_ = "invalid packet length " + std::to_string(h.incl_len);
        return false;
    }
    out.header = h;
    out.data.resize(h.incl_len);
    if (h.incl_len > 0 && !file_.read(reinterpret_cast<char*>(out.data.data()), h.incl_len)) {
        error_ = "truncated packet data at end of file";
        return false;
    }
    return true;
}

void PcapReader::close() {
    if (file_.is_open()) file_.close();
}

bool PcapWriter::open(const std::string& path, uint32_t link_type, uint32_t snaplen, bool nanosecond) {
    buffer_.resize(1 << 20);  // 1 MiB write buffer
    file_.rdbuf()->pubsetbuf(buffer_.data(), static_cast<std::streamsize>(buffer_.size()));
    file_.open(path, std::ios::binary | std::ios::trunc);
    if (!file_) return false;
    PcapGlobalHeader h;
    h.magic_number = nanosecond ? kMagicNsec : kMagicUsec;
    h.snaplen = snaplen;
    h.network = link_type;
    file_.write(reinterpret_cast<const char*>(&h), sizeof(h));
    return static_cast<bool>(file_);
}

bool PcapWriter::writePacket(const PcapPacketHeader& header, const uint8_t* data) {
    file_.write(reinterpret_cast<const char*>(&header), sizeof(header));
    if (header.incl_len > 0) file_.write(reinterpret_cast<const char*>(data), header.incl_len);
    return static_cast<bool>(file_);
}

void PcapWriter::close() {
    if (file_.is_open()) {
        file_.flush();
        file_.close();
    }
}

}  // namespace dpi
