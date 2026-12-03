// connection_tracker.h - Per-thread flow table: five-tuple flow tracking, TCP
// connection state, application classification and rule enforcement.
//
// Each fast-path thread owns exactly one ConnectionTracker, and the load
// balancer guarantees that both directions of a connection reach the same
// thread, so the flow table needs no locking.
#pragma once

#include <array>
#include <cstdint>
#include <map>
#include <string>
#include <unordered_map>

#include "event_logger.h"
#include "packet_parser.h"
#include "pcap_reader.h"
#include "rule_manager.h"
#include "types.h"

namespace dpi {

// A packet travelling through the pipeline.
struct Packet {
    uint64_t seq = 0;        // position in the input file, used to restore order
    uint64_t hash = 0;       // symmetric flow hash
    double timestamp = 0.0;  // seconds
    RawPacket raw;
    ParsedPacket parsed;
    bool forward = true;     // verdict, filled in by the fast path
};

enum class TcpState : uint8_t { None, SynSent, SynReceived, Established, Closing, Closed };
const char* tcpStateToString(TcpState s);

struct Flow {
    FiveTuple client;             // tuple oriented client -> server
    AppType app = AppType::Unknown;
    std::string host;             // SNI / HTTP Host / DNS query name
    bool inspection_done = false; // classification finished, payload no longer inspected
    Decision decision;            // current verdict for the whole flow
    Action reported = Action::Forward;  // last verdict written to the event log

    uint64_t packets = 0;
    uint64_t bytes = 0;
    uint64_t dropped = 0;
    double first_seen = 0.0;
    double last_seen = 0.0;

    // TCP connection tracking
    TcpState state = TcpState::None;
    bool client_fin = false;
    bool server_fin = false;

    // Minimal in-order reassembly of the client's first bytes, so a TLS
    // Client Hello split across several TCP segments is still parsed.
    std::string client_buf;
    uint32_t next_client_seq = 0;
    bool have_client_seq = false;
    uint16_t inspected_segments = 0;
};

struct AppCounters {
    uint64_t flows = 0;
    uint64_t packets = 0;
    uint64_t bytes = 0;
    uint64_t dropped_packets = 0;
};

struct TrackerStats {
    uint64_t flows_created = 0;
    uint64_t flows_expired = 0;
    uint64_t flows_blocked = 0;
    uint64_t flows_logged = 0;
    uint64_t tcp_established = 0;
};

class ConnectionTracker {
public:
    ConnectionTracker(const RuleManager& rules, EventLogger* logger);

    // Processes one packet and returns true to forward it, false to drop it.
    bool process(const Packet& pkt);

    // Folds all still-active flows into the per-application statistics.
    void finish();

    const std::array<AppCounters, kAppTypeCount>& appStats() const { return app_stats_; }
    const std::map<std::string, AppType>& detectedHosts() const { return hosts_; }
    const TrackerStats& stats() const { return stats_; }
    size_t activeFlows() const { return flows_.size(); }

    // Timeouts in capture time (seconds).
    static constexpr double kTcpIdleTimeout = 300.0;
    static constexpr double kUdpIdleTimeout = 60.0;
    static constexpr double kClosedLinger = 10.0;  // keep closed flows briefly for trailing ACKs

private:
    bool processNonFlow(const Packet& pkt);
    void updateTcpState(Flow& f, const ParsedPacket& p, bool from_client);
    void inspect(Flow& f, const Packet& pkt, bool from_client);
    void inspectTcp(Flow& f, const Packet& pkt, bool from_client);
    void inspectUdp(Flow& f, const Packet& pkt);
    void finishClassification(Flow& f, AppType app, const std::string& host);
    void applyDecision(Flow& f, double ts);
    void expireFlows(double now);
    void retire(const Flow& f);

    const RuleManager& rules_;
    EventLogger* logger_;
    std::unordered_map<FiveTuple, Flow, FiveTupleHash> flows_;
    std::array<AppCounters, kAppTypeCount> app_stats_{};
    std::map<std::string, AppType> hosts_;
    TrackerStats stats_;
    uint64_t packets_since_sweep_ = 0;
    double now_ = 0.0;
};

}  // namespace dpi
