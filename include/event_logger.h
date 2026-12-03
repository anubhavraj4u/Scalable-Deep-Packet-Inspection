// event_logger.h - Thread-safe CSV log of BLOCK and LOG rule hits (one
// record per flow, written when the flow's verdict is first decided).
#pragma once

#include <atomic>
#include <cstdint>
#include <fstream>
#include <mutex>
#include <string>

#include "rule_manager.h"
#include "types.h"

namespace dpi {

class EventLogger {
public:
    // path empty -> events are only counted (and printed if verbose).
    bool open(const std::string& path, bool verbose);
    void log(double timestamp, const Decision& decision, const FiveTuple& client, AppType app,
             const std::string& host);
    void close();
    uint64_t count() const { return count_.load(std::memory_order_relaxed); }

private:
    std::mutex mutex_;
    std::ofstream file_;
    bool verbose_ = false;
    std::atomic<uint64_t> count_{0};
};

}  // namespace dpi
