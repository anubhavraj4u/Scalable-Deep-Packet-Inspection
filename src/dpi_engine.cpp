// dpi_engine.cpp - Reader, load balancer, fast path and writer threads.
#include "dpi_engine.h"

#include <algorithm>
#include <chrono>
#include <cstdio>
#include <deque>
#include <iostream>
#include <optional>
#include <thread>

namespace dpi {

DpiEngine::DpiEngine(EngineConfig config, const RuleManager& rules) : config_(std::move(config)), rules_(rules) {}

bool DpiEngine::openFiles(std::string& error) {
    if (!reader_.open(config_.input_path)) {
        error = "input: " + reader_.error();
        return false;
    }
    if (!writer_.open(config_.output_path, reader_.linkType(), reader_.globalHeader().snaplen,
                      reader_.nanosecond())) {
        error = "cannot open output file " + config_.output_path;
        return false;
    }
    if (!logger_.open(config_.log_path, config_.verbose)) {
        error = "cannot open log file " + config_.log_path;
        return false;
    }
    return true;
}

bool DpiEngine::readPacket(Packet& pkt, uint64_t seq) {
    if (!reader_.readNextPacket(pkt.raw)) return false;
    pkt.seq = seq;
    pkt.forward = true;
    pkt.timestamp = pkt.raw.header.ts_sec + pkt.raw.header.ts_frac / (reader_.nanosecond() ? 1e9 : 1e6);
    ParseStatus st = PacketParser::parse(pkt.raw.data.data(), pkt.raw.data.size(), reader_.linkType(), pkt.parsed);

    // The reader is the only thread touching these counters, so relaxed
    // atomic increments are uncontended.
    stats_.total_packets.fetch_add(1, std::memory_order_relaxed);
    stats_.total_bytes.fetch_add(pkt.raw.header.incl_len, std::memory_order_relaxed);
    switch (st) {
        case ParseStatus::Ok:
            (pkt.parsed.isTcp() ? stats_.tcp_packets : stats_.udp_packets).fetch_add(1, std::memory_order_relaxed);
            pkt.hash = flowHash(pkt.parsed.tuple);
            break;
        case ParseStatus::OtherL4:
        case ParseStatus::Fragment:
            stats_.other_packets.fetch_add(1, std::memory_order_relaxed);
            pkt.hash = flowHash(pkt.parsed.tuple);
            break;
        case ParseStatus::NonIPv4:
            stats_.other_packets.fetch_add(1, std::memory_order_relaxed);
            pkt.hash = 0;
            break;
        case ParseStatus::Malformed:
            stats_.malformed_packets.fetch_add(1, std::memory_order_relaxed);
            pkt.hash = 0;
            break;
    }
    return true;
}

void DpiEngine::writeVerdict(const Packet& pkt) {
    if (!pkt.forward) return;
    if (!writer_.writePacket(pkt.raw.header, pkt.raw.data.data())) write_error_ = true;
}

bool DpiEngine::run(std::string& error) {
    if (config_.num_lbs < 1 || config_.fps_per_lb < 1) {
        error = "--lbs and --fps must be at least 1";
        return false;
    }
    if (!openFiles(error)) return false;

    auto start = std::chrono::steady_clock::now();
    bool ok = config_.single_thread ? runSingleThreaded(error) : runMultiThreaded(error);
    elapsed_seconds_ = std::chrono::duration<double>(std::chrono::steady_clock::now() - start).count();

    writer_.close();
    logger_.close();
    reader_.close();
    if (ok && !read_error_.empty()) {
        error = "input: " + read_error_;
        ok = false;
    }
    if (ok && write_error_) {
        error = "failed while writing " + config_.output_path;
        ok = false;
    }
    collectResults();
    return ok;
}

bool DpiEngine::runSingleThreaded(std::string& /*error*/) {
    trackers_.push_back(std::make_unique<ConnectionTracker>(rules_, &logger_));
    ConnectionTracker& tracker = *trackers_.front();
    Packet pkt;
    uint64_t seq = 0;
    while (readPacket(pkt, seq++)) {
        pkt.forward = tracker.process(pkt);
        if (pkt.forward) {
            stats_.forwarded.fetch_add(1, std::memory_order_relaxed);
            stats_.forwarded_bytes.fetch_add(pkt.raw.header.incl_len, std::memory_order_relaxed);
        } else {
            stats_.dropped.fetch_add(1, std::memory_order_relaxed);
        }
        writeVerdict(pkt);
    }
    read_error_ = reader_.error();
    return true;
}

bool DpiEngine::runMultiThreaded(std::string& /*error*/) {
    const int num_lbs = config_.num_lbs;
    const int num_fps = config_.num_lbs * config_.fps_per_lb;

    for (int i = 0; i < num_lbs; ++i)
        lb_queues_.push_back(std::make_unique<ThreadSafeQueue<Batch>>(config_.queue_capacity));
    for (int i = 0; i < num_fps; ++i) {
        fp_queues_.push_back(std::make_unique<ThreadSafeQueue<Batch>>(config_.queue_capacity));
        trackers_.push_back(std::make_unique<ConnectionTracker>(rules_, &logger_));
    }
    output_queue_ = std::make_unique<ThreadSafeQueue<Batch>>(config_.queue_capacity * 2);
    lb_dispatched_ = std::vector<ThreadCounter>(static_cast<size_t>(num_lbs));
    fp_processed_ = std::vector<ThreadCounter>(static_cast<size_t>(num_fps));

    std::thread writer_thread(&DpiEngine::writerLoop, this);
    std::vector<std::thread> fp_threads, lb_threads;
    for (int i = 0; i < num_fps; ++i) fp_threads.emplace_back(&DpiEngine::fastPathLoop, this, i);
    for (int i = 0; i < num_lbs; ++i) lb_threads.emplace_back(&DpiEngine::loadBalancerLoop, this, i);

    if (!config_.quiet) std::cout << "[Reader] Processing packets...\n";

    // Reader: route each packet to a load balancer by its symmetric flow hash.
    std::vector<Batch> pending(static_cast<size_t>(num_lbs));
    for (auto& b : pending) b.reserve(config_.batch_size);
    uint64_t seq = 0;
    Packet pkt;
    while (readPacket(pkt, seq)) {
        ++seq;
        size_t lb = static_cast<size_t>(pkt.hash % static_cast<uint64_t>(num_lbs));
        pending[lb].push_back(std::move(pkt));
        pkt = Packet{};
        if (pending[lb].size() >= config_.batch_size) {
            lb_queues_[lb]->push(std::move(pending[lb]));
            pending[lb] = Batch{};
            pending[lb].reserve(config_.batch_size);
        }
    }
    read_error_ = reader_.error();
    for (size_t i = 0; i < pending.size(); ++i)
        if (!pending[i].empty()) lb_queues_[i]->push(std::move(pending[i]));
    // Orderly shutdown, stage by stage: closing a queue lets its consumers
    // drain the remaining items and then exit, so no thread can hang.
    for (auto& q : lb_queues_) q->close();
    for (auto& t : lb_threads) t.join();
    for (auto& q : fp_queues_) q->close();
    for (auto& t : fp_threads) t.join();
    output_queue_->close();
    writer_thread.join();
    if (!config_.quiet) std::cout << "[Reader] Done reading " << seq << " packets\n";
    return true;
}

void DpiEngine::loadBalancerLoop(int lb_index) {
    const uint64_t num_lbs = static_cast<uint64_t>(config_.num_lbs);
    const uint64_t fps = static_cast<uint64_t>(config_.fps_per_lb);
    const size_t base = static_cast<size_t>(lb_index) * config_.fps_per_lb;
    std::vector<Batch> out(fps);

    while (auto batch = lb_queues_[lb_index]->pop()) {
        for (Packet& p : *batch) {
            // The reader already used (hash % num_lbs). Using the SAME bits
            // again would send every packet of this LB to one FP (the original
            // bug: FP1 and FP2 processed 0 packets). Dividing first uses the
            // next, independent part of the hash.
            size_t fp = static_cast<size_t>((p.hash / num_lbs) % fps);
            out[fp].push_back(std::move(p));
        }
        lb_dispatched_[lb_index].value.fetch_add(batch->size(), std::memory_order_relaxed);
        for (size_t i = 0; i < out.size(); ++i) {
            if (out[i].empty()) continue;
            fp_queues_[base + i]->push(std::move(out[i]));
            out[i] = Batch{};
        }
    }
}

void DpiEngine::fastPathLoop(int fp_index) {
    ConnectionTracker& tracker = *trackers_[fp_index];
    while (auto batch = fp_queues_[fp_index]->pop()) {
        uint64_t fwd = 0, drop = 0, fwd_bytes = 0;
        for (Packet& p : *batch) {
            p.forward = tracker.process(p);
            if (p.forward) {
                ++fwd;
                fwd_bytes += p.raw.header.incl_len;
            } else {
                ++drop;
                std::vector<uint8_t>().swap(p.raw.data);  // dropped: free the payload early
            }
        }
        // Publish this batch's counters with one atomic add each.
        stats_.forwarded.fetch_add(fwd, std::memory_order_relaxed);
        stats_.dropped.fetch_add(drop, std::memory_order_relaxed);
        stats_.forwarded_bytes.fetch_add(fwd_bytes, std::memory_order_relaxed);
        fp_processed_[fp_index].value.fetch_add(batch->size(), std::memory_order_relaxed);
        output_queue_->push(std::move(*batch));
    }
}

void DpiEngine::writerLoop() {
    // Fast paths finish batches in any order. Packets are re-sequenced using
    // the reader's sequence number so the output keeps the input order.
    std::deque<std::optional<Packet>> window;
    uint64_t next_seq = 0;
    while (auto batch = output_queue_->pop()) {
        for (Packet& p : *batch) {
            size_t idx = static_cast<size_t>(p.seq - next_seq);
            if (idx >= window.size()) window.resize(idx + 1);
            window[idx] = std::move(p);
        }
        while (!window.empty() && window.front().has_value()) {
            writeVerdict(*window.front());
            window.pop_front();
            ++next_seq;
        }
    }
}

void DpiEngine::collectResults() {
    for (auto& t : trackers_) {
        t->finish();
        for (size_t i = 0; i < kAppTypeCount; ++i) {
            const AppCounters& c = t->appStats()[i];
            app_stats_[i].flows += c.flows;
            app_stats_[i].packets += c.packets;
            app_stats_[i].bytes += c.bytes;
            app_stats_[i].dropped_packets += c.dropped_packets;
        }
        for (const auto& kv : t->detectedHosts()) hosts_.insert(kv);
        const TrackerStats& s = t->stats();
        tracker_totals_.flows_created += s.flows_created;
        tracker_totals_.flows_expired += s.flows_expired;
        tracker_totals_.flows_blocked += s.flows_blocked;
        tracker_totals_.flows_logged += s.flows_logged;
        tracker_totals_.tcp_established += s.tcp_established;
    }
}

namespace {
void line(const char* label, uint64_t value) { std::printf("  %-26s %12llu\n", label, static_cast<unsigned long long>(value)); }
}  // namespace

void DpiEngine::printReport() const {
    if (config_.quiet) return;
    uint64_t total = stats_.total_packets.load();
    double secs = elapsed_seconds_ > 0 ? elapsed_seconds_ : 1e-9;

    std::printf("\n================= PROCESSING REPORT =================\n");
    line("Total packets:", total);
    line("Total bytes:", stats_.total_bytes.load());
    line("TCP packets:", stats_.tcp_packets.load());
    line("UDP packets:", stats_.udp_packets.load());
    line("Other packets:", stats_.other_packets.load());
    line("Malformed packets:", stats_.malformed_packets.load());
    std::printf("-----------------------------------------------------\n");
    line("Forwarded:", stats_.forwarded.load());
    line("Dropped:", stats_.dropped.load());
    line("Flows tracked:", tracker_totals_.flows_created);
    line("TCP handshakes completed:", tracker_totals_.tcp_established);
    line("Flows blocked:", tracker_totals_.flows_blocked);
    line("Flows logged:", tracker_totals_.flows_logged);
    std::printf("-----------------------------------------------------\n");
    std::printf("  %-26s %12.3f s\n", "Processing time:", elapsed_seconds_);
    std::printf("  %-26s %12.2f Mpps\n", "Throughput:", total / secs / 1e6);
    std::printf("  %-26s %12.2f Gbps\n", "", stats_.total_bytes.load() * 8.0 / secs / 1e9);

    if (!config_.single_thread) {
        std::printf("-----------------------------------------------------\n");
        std::printf("  THREAD STATISTICS\n");
        char label[48];
        for (size_t i = 0; i < lb_dispatched_.size(); ++i) {
            std::snprintf(label, sizeof(label), "LB%zu dispatched:", i);
            line(label, lb_dispatched_[i].value.load());
        }
        for (size_t i = 0; i < fp_processed_.size(); ++i) {
            std::snprintf(label, sizeof(label), "FP%zu processed:", i);
            line(label, fp_processed_[i].value.load());
        }
    }

    std::printf("-----------------------------------------------------\n");
    std::printf("  APPLICATION BREAKDOWN (by flow, both directions)\n");
    std::printf("  %-12s %7s %9s %7s %9s\n", "App", "Flows", "Packets", "%", "Dropped");
    std::vector<size_t> order;
    for (size_t i = 0; i < kAppTypeCount; ++i)
        if (app_stats_[i].packets > 0) order.push_back(i);
    std::sort(order.begin(), order.end(),
              [&](size_t a, size_t b) { return app_stats_[a].packets > app_stats_[b].packets; });
    for (size_t i : order) {
        const AppCounters& c = app_stats_[i];
        std::printf("  %-12s %7llu %9llu %6.1f%% %9llu%s\n", appTypeToString(static_cast<AppType>(i)),
                    static_cast<unsigned long long>(c.flows), static_cast<unsigned long long>(c.packets),
                    total ? 100.0 * c.packets / total : 0.0, static_cast<unsigned long long>(c.dropped_packets),
                    c.dropped_packets ? "  (BLOCKED)" : "");
    }
    std::printf("=====================================================\n");

    if (!hosts_.empty()) {
        std::printf("\n[Detected domains]\n");
        size_t shown = 0;
        for (const auto& kv : hosts_) {
            if (++shown > 50) {
                std::printf("  ... and %zu more\n", hosts_.size() - 50);
                break;
            }
            std::printf("  - %-28s -> %s\n", kv.first.c_str(), appTypeToString(kv.second));
        }
    }
}

}  // namespace dpi
