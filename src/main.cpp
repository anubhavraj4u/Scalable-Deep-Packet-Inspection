// main.cpp - Command-line front end for the DPI engine.
#include <cstdlib>
#include <iostream>
#include <string>

#include "dpi_engine.h"
#include "rule_manager.h"

using namespace dpi;

namespace {

void printUsage(const char* prog) {
    std::cout
        << "DPI Engine v3.0 - multi-threaded deep packet inspection\n\n"
        << "Usage: " << prog << " <input.pcap> <output.pcap> [options]\n\n"
        << "Rules (repeatable; precedence: allow > block > log):\n"
        << "  --block-app <app>       Drop flows of an application (YouTube, TikTok, ...)\n"
        << "  --block-domain <dom>    Drop flows whose SNI/Host/DNS name matches <dom>\n"
        << "  --block-ip <ip>         Drop all traffic to or from <ip>\n"
        << "  --log-app|--log-domain|--log-ip <v>   Forward, but record the flow in the log\n"
        << "  --allow-app|--allow-domain|--allow-ip <v> Always forward (overrides block)\n"
        << "  --rules <file>          Load rules from a file ('block domain tiktok.com')\n\n"
        << "Domain matching: 'tiktok.com' matches tiktok.com and *.tiktok.com;\n"
        << "a keyword without a dot ('facebook') matches any whole label.\n\n"
        << "Engine:\n"
        << "  --lbs <n>               Load balancer threads (default 2)\n"
        << "  --fps <n>               Fast path threads per load balancer (default 2)\n"
        << "  --single-thread         Process everything on one thread (baseline)\n"
        << "  --log-file <file.csv>   Write BLOCK/LOG events as CSV\n"
        << "  --verbose               Print every BLOCK/LOG event\n"
        << "  --quiet                 Print nothing except errors\n"
        << "  -h, --help              Show this help\n\n"
        << "Applications: " << allAppNames() << "\n\n"
        << "Example:\n  " << prog
        << " test_dpi.pcap filtered.pcap --block-app YouTube --block-ip 192.168.1.50 --log-domain github.com\n";
}

bool parseCount(const std::string& text, int& out) {
    char* end = nullptr;
    long v = std::strtol(text.c_str(), &end, 10);
    if (end == text.c_str() || *end != '\0' || v < 1 || v > 64) return false;
    out = static_cast<int>(v);
    return true;
}

}  // namespace

int main(int argc, char* argv[]) {
    EngineConfig config;
    RuleManager rules;
    std::string error;

    for (int i = 1; i < argc; ++i) {
        std::string arg = argv[i];
        if (arg == "-h" || arg == "--help") {
            printUsage(argv[0]);
            return 0;
        }
    }
    if (argc < 3) {
        printUsage(argv[0]);
        return 1;
    }
    config.input_path = argv[1];
    config.output_path = argv[2];

    for (int i = 3; i < argc; ++i) {
        std::string arg = argv[i];
        auto value = [&](std::string& out) {
            if (i + 1 >= argc) {
                std::cerr << "Error: " << arg << " needs a value\n";
                return false;
            }
            out = argv[++i];
            return true;
        };
        std::string v;

        struct RuleFlag {
            const char* flag;
            Action action;
            MatchKind kind;
        };
        static const RuleFlag kRuleFlags[] = {
            {"--block-app", Action::Block, MatchKind::App},       {"--block-domain", Action::Block, MatchKind::Domain},
            {"--block-ip", Action::Block, MatchKind::IP},         {"--log-app", Action::Log, MatchKind::App},
            {"--log-domain", Action::Log, MatchKind::Domain},     {"--log-ip", Action::Log, MatchKind::IP},
            {"--allow-app", Action::Forward, MatchKind::App},     {"--allow-domain", Action::Forward, MatchKind::Domain},
            {"--allow-ip", Action::Forward, MatchKind::IP},
        };
        bool handled = false;
        for (const auto& rf : kRuleFlags) {
            if (arg != rf.flag) continue;
            handled = true;
            if (!value(v)) return 1;
            if (!rules.addRule(rf.action, rf.kind, v, error)) {
                std::cerr << "Error: " << arg << ": " << error << "\n";
                return 1;
            }
        }
        if (handled) continue;

        if (arg == "--rules") {
            if (!value(v)) return 1;
            if (!rules.loadFile(v, error)) {
                std::cerr << "Error: " << error << "\n";
                return 1;
            }
        } else if (arg == "--lbs" || arg == "--fps") {
            if (!value(v)) return 1;
            int n = 0;
            if (!parseCount(v, n)) {
                std::cerr << "Error: " << arg << " must be a number from 1 to 64\n";
                return 1;
            }
            (arg == "--lbs" ? config.num_lbs : config.fps_per_lb) = n;
        } else if (arg == "--single-thread") {
            config.single_thread = true;
        } else if (arg == "--log-file") {
            if (!value(config.log_path)) return 1;
        } else if (arg == "--verbose") {
            config.verbose = true;
        } else if (arg == "--quiet") {
            config.quiet = true;
        } else {
            std::cerr << "Error: unknown option '" << arg << "' (see --help)\n";
            return 1;
        }
    }

    if (!config.quiet) {
        std::cout << "DPI Engine v3.0\n";
        if (config.single_thread) {
            std::cout << "Mode: single-threaded\n";
        } else {
            std::cout << "Mode: multi-threaded, " << config.num_lbs << " load balancer(s) x " << config.fps_per_lb
                      << " fast path(s) = " << config.num_lbs * config.fps_per_lb << " FP threads\n";
        }
        for (const Rule& r : rules.rules()) std::cout << "[Rule] " << r.description << "\n";
    }

    DpiEngine engine(config, rules);
    if (!engine.run(error)) {
        std::cerr << "Error: " << error << "\n";
        return 1;
    }
    engine.printReport();
    return 0;
}
