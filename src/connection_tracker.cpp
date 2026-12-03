// connection_tracker.cpp - Flow tracking, classification and enforcement.
#include "connection_tracker.h"

#include "sni_extractor.h"

namespace dpi {

namespace {

constexpr size_t kMaxInspectBytes = 16 * 1024;  // stop buffering after 16 KiB
constexpr uint16_t kMaxInspectSegments = 8;     // ... or 8 client segments
constexpr size_t kMaxRecordedHosts = 100000;
constexpr uint64_t kSweepInterval = 8192;       // packets between expiry sweeps

// Classification used when payload inspection is impossible or inconclusive.
AppType portFallback(const FiveTuple& client) {
    if (client.protocol == 6) {
        if (client.dst_port == 443) return AppType::HTTPS;
        if (client.dst_port == 80 || client.dst_port == 8080) return AppType::HTTP;
    }
    if (client.dst_port == 53 || client.src_port == 53) return AppType::DNS;
    return AppType::Unknown;
}

}  // namespace

const char* tcpStateToString(TcpState s) {
    switch (s) {
        case TcpState::None: return "NONE";
        case TcpState::SynSent: return "SYN_SENT";
        case TcpState::SynReceived: return "SYN_RECEIVED";
        case TcpState::Established: return "ESTABLISHED";
        case TcpState::Closing: return "CLOSING";
        case TcpState::Closed: return "CLOSED";
    }
    return "?";
}

ConnectionTracker::ConnectionTracker(const RuleManager& rules, EventLogger* logger)
    : rules_(rules), logger_(logger) {}

bool ConnectionTracker::process(const Packet& pkt) {
    const ParsedPacket& p = pkt.parsed;
    if (pkt.timestamp > now_) now_ = pkt.timestamp;
    if (++packets_since_sweep_ >= kSweepInterval) {
        packets_since_sweep_ = 0;
        expireFlows(now_);
    }
    if (!p.hasTransport()) return processNonFlow(pkt);

    // Both directions map to the same key (see FiveTuple::normalized).
    auto [it, inserted] = flows_.try_emplace(p.tuple.normalized());
    Flow& f = it->second;
    if (inserted) {
        // The client is whoever sent the first packet - unless that packet is
        // a SYN-ACK (capture started mid-handshake), which comes from the server.
        bool syn_ack = p.isTcp() && (p.tcp_flags & kTcpSyn) && (p.tcp_flags & kTcpAck);
        f.client = syn_ack ? p.tuple.reversed() : p.tuple;
        f.first_seen = pkt.timestamp;
        f.decision = rules_.evaluate(f.client, AppType::Unknown, "");  // IP rules apply from packet one
        ++stats_.flows_created;
    }
    bool from_client = (p.tuple == f.client);

    ++f.packets;
    f.bytes += pkt.raw.header.incl_len;
    f.last_seen = pkt.timestamp;

    if (p.isTcp()) updateTcpState(f, p, from_client);
    if (!f.inspection_done) inspect(f, pkt, from_client);
    applyDecision(f, pkt.timestamp);

    if (f.decision.action == Action::Block) {
        ++f.dropped;
        return false;
    }
    return true;
}

bool ConnectionTracker::processNonFlow(const Packet& pkt) {
    // IPv4 without ports (ICMP, non-first fragments): only IP rules can apply.
    const ParsedPacket& p = pkt.parsed;
    if (p.status == ParseStatus::OtherL4 || p.status == ParseStatus::Fragment) {
        return rules_.evaluate(p.tuple, AppType::Unknown, "").action != Action::Block;
    }
    return true;  // ARP, IPv6, malformed: not inspected, forwarded unchanged
}

void ConnectionTracker::updateTcpState(Flow& f, const ParsedPacket& p, bool from_client) {
    uint8_t fl = p.tcp_flags;
    if (fl & kTcpRst) {
        f.state = TcpState::Closed;
        return;
    }
    if ((fl & kTcpSyn) && !(fl & kTcpAck)) {
        if (from_client) {
            f.state = TcpState::SynSent;
            f.next_client_seq = p.tcp_seq + 1;  // SYN consumes one sequence number
            f.have_client_seq = true;
        }
    } else if ((fl & kTcpSyn) && (fl & kTcpAck)) {
        if (f.state == TcpState::SynSent || f.state == TcpState::None) f.state = TcpState::SynReceived;
    } else if (f.state == TcpState::SynReceived && (fl & kTcpAck) && from_client) {
        f.state = TcpState::Established;
        ++stats_.tcp_established;
    } else if (f.state == TcpState::None && p.payload_length > 0) {
        f.state = TcpState::Established;  // joined an existing connection mid-stream
    }
    if (fl & kTcpFin) {
        (from_client ? f.client_fin : f.server_fin) = true;
        f.state = (f.client_fin && f.server_fin) ? TcpState::Closed : TcpState::Closing;
    }
}

void ConnectionTracker::inspect(Flow& f, const Packet& pkt, bool from_client) {
    if (pkt.parsed.payload_length == 0) return;
    if (pkt.parsed.isTcp()) inspectTcp(f, pkt, from_client);
    else inspectUdp(f, pkt);
}

void ConnectionTracker::inspectTcp(Flow& f, const Packet& pkt, bool from_client) {
    if (!from_client) return;  // the hostname is in the client's first bytes
    const ParsedPacket& p = pkt.parsed;
    const uint8_t* payload = pkt.raw.data.data() + p.payload_offset;
    size_t len = p.payload_length;

    // In-order reassembly: append only bytes we have not seen yet.
    if (!f.have_client_seq) {
        f.next_client_seq = p.tcp_seq;
        f.have_client_seq = true;
    }
    int32_t delta = static_cast<int32_t>(p.tcp_seq - f.next_client_seq);
    if (delta > 0) {  // gap: a segment is missing, give up on payload inspection
        finishClassification(f, portFallback(f.client), "");
        return;
    }
    size_t overlap = static_cast<size_t>(-static_cast<int64_t>(delta));
    if (overlap >= len) return;  // pure retransmission
    size_t fresh = len - overlap;
    size_t room = kMaxInspectBytes - f.client_buf.size();
    if (fresh > room) fresh = room;
    f.client_buf.append(reinterpret_cast<const char*>(payload + overlap), fresh);
    f.next_client_seq += static_cast<uint32_t>(fresh);
    ++f.inspected_segments;

    const auto* buf = reinterpret_cast<const uint8_t*>(f.client_buf.data());
    size_t n = f.client_buf.size();
    bool give_up = n >= kMaxInspectBytes || f.inspected_segments >= kMaxInspectSegments;
    std::string host;

    switch (extractTlsSni(buf, n, host)) {
        case ExtractResult::Found: {
            AppType app = hostToAppType(host);
            finishClassification(f, app == AppType::Unknown ? AppType::HTTPS : app, host);
            return;
        }
        case ExtractResult::NoHost: finishClassification(f, AppType::HTTPS, ""); return;
        case ExtractResult::Incomplete:
            if (give_up) finishClassification(f, portFallback(f.client), "");
            return;  // wait for the next segment
        case ExtractResult::NotMatched: break;
    }
    switch (extractHttpHost(buf, n, host)) {
        case ExtractResult::Found: {
            AppType app = hostToAppType(host);
            finishClassification(f, app == AppType::Unknown ? AppType::HTTP : app, host);
            return;
        }
        case ExtractResult::NoHost: finishClassification(f, AppType::HTTP, ""); return;
        case ExtractResult::Incomplete:
            if (give_up) finishClassification(f, AppType::HTTP, "");
            return;
        case ExtractResult::NotMatched: finishClassification(f, portFallback(f.client), ""); return;
    }
}

void ConnectionTracker::inspectUdp(Flow& f, const Packet& pkt) {
    const ParsedPacket& p = pkt.parsed;
    const uint8_t* payload = pkt.raw.data.data() + p.payload_offset;
    std::string host;
    if (p.tuple.src_port == 53 || p.tuple.dst_port == 53) {
        extractDnsQuery(payload, p.payload_length, host);  // host stays empty if not found
        finishClassification(f, AppType::DNS, host);
        return;
    }
    if ((p.tuple.dst_port == 443 || p.tuple.src_port == 443) && isQuicInitial(payload, p.payload_length)) {
        finishClassification(f, AppType::QUIC, "");
        return;
    }
    finishClassification(f, portFallback(f.client), "");
}

void ConnectionTracker::finishClassification(Flow& f, AppType app, const std::string& host) {
    f.app = app;
    f.host = host;
    f.inspection_done = true;
    std::string().swap(f.client_buf);  // release the reassembly buffer
    if (!host.empty() && hosts_.size() < kMaxRecordedHosts) {
        hosts_.emplace(host, f.app == AppType::DNS ? hostToAppType(host) : f.app);
    }
    // A BLOCK verdict is final; otherwise re-evaluate with the new information.
    if (f.decision.action != Action::Block) f.decision = rules_.evaluate(f.client, f.app, f.host);
}

void ConnectionTracker::applyDecision(Flow& f, double ts) {
    Action a = f.decision.action;
    // Report each flow once, and again only if a LOG verdict escalates to BLOCK.
    if (a == Action::Forward || a == f.reported) return;
    if (f.reported == Action::Block) return;
    f.reported = a;
    if (f.decision.action == Action::Block) ++stats_.flows_blocked;
    else ++stats_.flows_logged;
    if (logger_) logger_->log(ts, f.decision, f.client, f.app, f.host);
}

void ConnectionTracker::expireFlows(double now) {
    for (auto it = flows_.begin(); it != flows_.end();) {
        const Flow& f = it->second;
        double idle = now - f.last_seen;
        bool expired = (f.state == TcpState::Closed && idle > kClosedLinger) ||
                       (f.client.protocol == 6 && idle > kTcpIdleTimeout) ||
                       (f.client.protocol != 6 && idle > kUdpIdleTimeout);
        if (expired) {
            retire(f);
            ++stats_.flows_expired;
            it = flows_.erase(it);
        } else {
            ++it;
        }
    }
}

void ConnectionTracker::retire(const Flow& f) {
    AppCounters& c = app_stats_[static_cast<size_t>(f.app)];
    ++c.flows;
    c.packets += f.packets;
    c.bytes += f.bytes;
    c.dropped_packets += f.dropped;
}

void ConnectionTracker::finish() {
    for (const auto& kv : flows_) retire(kv.second);
    flows_.clear();
}

}  // namespace dpi
