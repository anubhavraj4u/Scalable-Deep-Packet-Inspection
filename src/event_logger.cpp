// event_logger.cpp
#include "event_logger.h"

#include <cstdio>
#include <iostream>

namespace dpi {

bool EventLogger::open(const std::string& path, bool verbose) {
    verbose_ = verbose;
    if (path.empty()) return true;
    file_.open(path, std::ios::trunc);
    if (!file_) return false;
    file_ << "timestamp,action,rule,src_ip,src_port,dst_ip,dst_port,protocol,app,host\n";
    return true;
}

void EventLogger::log(double timestamp, const Decision& decision, const FiveTuple& client, AppType app,
                      const std::string& host) {
    count_.fetch_add(1, std::memory_order_relaxed);
    if (!file_.is_open() && !verbose_) return;

    char ts[32];
    std::snprintf(ts, sizeof(ts), "%.6f", timestamp);
    const char* rule = decision.rule ? decision.rule->description.c_str() : "";

    std::lock_guard<std::mutex> lock(mutex_);
    if (file_.is_open()) {
        file_ << ts << ',' << actionToString(decision.action) << ",\"" << rule << "\","
              << ipToString(client.src_ip) << ',' << client.src_port << ',' << ipToString(client.dst_ip) << ','
              << client.dst_port << ',' << protocolName(client.protocol) << ',' << appTypeToString(app) << ','
              << host << '\n';
    }
    if (verbose_) {
        std::cout << "[" << actionToString(decision.action) << "] " << client.toString() << "  app="
                  << appTypeToString(app) << (host.empty() ? "" : "  host=" + host) << "  (" << rule << ")\n";
    }
}

void EventLogger::close() {
    std::lock_guard<std::mutex> lock(mutex_);
    if (file_.is_open()) file_.close();
}

}  // namespace dpi
