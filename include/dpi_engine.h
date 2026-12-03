// dpi_engine.h - Orchestrates the multi-threaded pipeline:
//
//   Reader --hash--> LB threads --hash--> FP threads --> Writer (re-orders)
//
// Packets move between stages in batches through bounded ThreadSafeQueues.
#pragma once

#include <array>
#include <atomic>
#include <cstdint>
#include <map>
#include <memory>
#include <string>
#include <vector>

#include "connection_tracker.h"
#include "event_logger.h"
#include "rule_manager.h"
#include "thread_safe_queue.h"

namespace dpi {

struct EngineConfig {
    std::string input_path;
    std::string output_path;
    std::string log_path;         // CSV of BLOCK/LOG events (optional)
    int num_lbs = 2;              // load balancer threads
    int fps_per_lb = 2;           // fast path threads per load balancer
    bool single_thread = false;   // run everything on one thread (baseline)
    size_t batch_size = 64;       // packets per queue item
    size_t queue_capacity = 256;  // batches per queue
    bool verbose = false;
    bool quiet = false;
};

// Counters updated concurrently by several threads, hence std::atomic.
// Each thread accumulates locally and publishes once per batch, which keeps
// cache-line contention low.
struct EngineStats {
    std::atomic<uint64_t> total_packets{0};
    std::atomic<uint64_t> total_bytes{0};
    std::atomic<uint64_t> tcp_packets{0};
    std::atomic<uint64_t> udp_packets{0};
    std::atomic<uint64_t> other_packets{0};
    std::atomic<uint64_t> malformed_packets{0};
    std::atomic<uint64_t> forwarded{0};
    std::atomic<uint64_t> dropped{0};
    std::atomic<uint64_t> forwarded_bytes{0};
};

struct alignas(64) ThreadCounter {
    std::atomic<uint64_t> value{0};
};

class DpiEngine {
public:
    DpiEngine(EngineConfig config, const RuleManager& rules);
    bool run(std::string& error);
    void printReport() const;

    const EngineStats& stats() const { return stats_; }

private:
    using Batch = std::vector<Packet>;

    bool openFiles(std::string& error);
    bool runSingleThreaded(std::string& error);
    bool runMultiThreaded(std::string& error);
    bool readPacket(Packet& pkt, uint64_t seq);
    void loadBalancerLoop(int lb_index);
    void fastPathLoop(int fp_index);
    void writerLoop();
    void writeVerdict(const Packet& pkt);
    void collectResults();

    EngineConfig config_;
    const RuleManager& rules_;
    EventLogger logger_;
    PcapReader reader_;
    PcapWriter writer_;
    EngineStats stats_;

    std::vector<std::unique_ptr<ThreadSafeQueue<Batch>>> lb_queues_;
    std::vector<std::unique_ptr<ThreadSafeQueue<Batch>>> fp_queues_;
    std::unique_ptr<ThreadSafeQueue<Batch>> output_queue_;
    std::vector<std::unique_ptr<ConnectionTracker>> trackers_;
    std::vector<ThreadCounter> lb_dispatched_;
    std::vector<ThreadCounter> fp_processed_;

    // Aggregated after all threads finish.
    std::array<AppCounters, kAppTypeCount> app_stats_{};
    std::map<std::string, AppType> hosts_;
    TrackerStats tracker_totals_;
    double elapsed_seconds_ = 0.0;
    bool write_error_ = false;
    std::string read_error_;
};

}  // namespace dpi
