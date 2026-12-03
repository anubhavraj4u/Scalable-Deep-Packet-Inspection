// rule_manager.cpp - Rule parsing and evaluation.
#include "rule_manager.h"

#include <fstream>
#include <sstream>

namespace dpi {

const char* actionToString(Action a) {
    switch (a) {
        case Action::Forward: return "FORWARD";
        case Action::Block: return "BLOCK";
        case Action::Log: return "LOG";
    }
    return "?";
}

namespace {
const char* kindToString(MatchKind k) {
    switch (k) {
        case MatchKind::IP: return "ip";
        case MatchKind::App: return "app";
        case MatchKind::Domain: return "domain";
    }
    return "?";
}
const char* actionVerb(Action a) {
    switch (a) {
        case Action::Forward: return "allow";
        case Action::Block: return "block";
        case Action::Log: return "log";
    }
    return "?";
}
}  // namespace

bool RuleManager::addRule(Action action, MatchKind kind, const std::string& value, std::string& error) {
    Rule r;
    r.action = action;
    r.kind = kind;
    switch (kind) {
        case MatchKind::IP:
            if (!parseIPv4(value, r.ip)) {
                error = "invalid IPv4 address '" + value + "'";
                return false;
            }
            break;
        case MatchKind::App:
            if (!appTypeFromString(value, r.app) || r.app == AppType::Unknown) {
                error = "unknown application '" + value + "'. Known: " + allAppNames();
                return false;
            }
            break;
        case MatchKind::Domain:
            r.domain = toLower(value);
            if (r.domain.empty()) {
                error = "empty domain";
                return false;
            }
            break;
    }
    r.description = std::string(actionVerb(action)) + " " + kindToString(kind) + " " +
                    (kind == MatchKind::App ? appTypeToString(r.app) : value);
    rules_.push_back(std::move(r));
    return true;
}

bool RuleManager::loadFile(const std::string& path, std::string& error) {
    std::ifstream in(path);
    if (!in) {
        error = "could not open rules file " + path;
        return false;
    }
    std::string line;
    int line_no = 0;
    while (std::getline(in, line)) {
        ++line_no;
        size_t hash = line.find('#');
        if (hash != std::string::npos) line.resize(hash);
        std::istringstream ss(line);
        std::string verb, kind, value, extra;
        if (!(ss >> verb)) continue;  // blank / comment line
        if (!(ss >> kind >> value) || (ss >> extra)) {
            error = path + ":" + std::to_string(line_no) + ": expected '<allow|block|log> <ip|app|domain> <value>'";
            return false;
        }
        verb = toLower(verb);
        kind = toLower(kind);
        Action a;
        if (verb == "block" || verb == "drop") a = Action::Block;
        else if (verb == "log" || verb == "alert") a = Action::Log;
        else if (verb == "allow" || verb == "forward") a = Action::Forward;
        else {
            error = path + ":" + std::to_string(line_no) + ": unknown action '" + verb + "'";
            return false;
        }
        MatchKind k;
        if (kind == "ip") k = MatchKind::IP;
        else if (kind == "app") k = MatchKind::App;
        else if (kind == "domain") k = MatchKind::Domain;
        else {
            error = path + ":" + std::to_string(line_no) + ": unknown match type '" + kind + "'";
            return false;
        }
        std::string sub_error;
        if (!addRule(a, k, value, sub_error)) {
            error = path + ":" + std::to_string(line_no) + ": " + sub_error;
            return false;
        }
    }
    return true;
}

bool RuleManager::matches(const Rule& rule, const FiveTuple& tuple, AppType app, const std::string& host) const {
    switch (rule.kind) {
        case MatchKind::IP: return tuple.src_ip == rule.ip || tuple.dst_ip == rule.ip;
        case MatchKind::App: return app == rule.app;
        case MatchKind::Domain: return !host.empty() && domainMatches(host, rule.domain);
    }
    return false;
}

Decision RuleManager::evaluate(const FiveTuple& tuple, AppType app, const std::string& host) const {
    const Rule* block = nullptr;
    const Rule* log = nullptr;
    for (const Rule& r : rules_) {
        if (!matches(r, tuple, app, host)) continue;
        if (r.action == Action::Forward) return {Action::Forward, &r};  // allow wins immediately
        if (r.action == Action::Block && block == nullptr) block = &r;
        if (r.action == Action::Log && log == nullptr) log = &r;
    }
    if (block != nullptr) return {Action::Block, block};
    if (log != nullptr) return {Action::Log, log};
    return {};
}

}  // namespace dpi
