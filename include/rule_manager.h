// rule_manager.h - Policy rules with three actions: FORWARD (allow), BLOCK
// and LOG. Rules are loaded once at start-up and never modified while worker
// threads run, so evaluate() is lock-free and safe to call concurrently.
#pragma once

#include <cstdint>
#include <string>
#include <vector>

#include "types.h"

namespace dpi {

enum class Action : uint8_t {
    Forward,  // explicit allow; overrides BLOCK and LOG (e.g. allow a subdomain)
    Block,    // drop every packet of the flow, in both directions
    Log,      // forward, but write an alert record for the flow
};

const char* actionToString(Action a);

enum class MatchKind : uint8_t { IP, App, Domain };

struct Rule {
    Action action = Action::Block;
    MatchKind kind = MatchKind::Domain;
    uint32_t ip = 0;          // MatchKind::IP: matches source OR destination
    AppType app = AppType::Unknown;
    std::string domain;       // MatchKind::Domain: see domainMatches()
    std::string description;  // human readable, e.g. "block app YouTube"
};

struct Decision {
    Action action = Action::Forward;
    const Rule* rule = nullptr;  // rule that produced the decision, null = default forward
};

class RuleManager {
public:
    // Each add* returns false and fills `error` on invalid input.
    bool addRule(Action action, MatchKind kind, const std::string& value, std::string& error);

    // Rules file format, one rule per line, '#' starts a comment:
    //   block  app     YouTube
    //   block  domain  tiktok.com
    //   block  ip      192.168.1.50
    //   log    domain  github.com
    //   allow  domain  business.facebook.com
    bool loadFile(const std::string& path, std::string& error);

    // Precedence: FORWARD (allow) > BLOCK > LOG > default forward.
    Decision evaluate(const FiveTuple& tuple, AppType app, const std::string& host) const;

    const std::vector<Rule>& rules() const { return rules_; }
    bool empty() const { return rules_.empty(); }

private:
    bool matches(const Rule& rule, const FiveTuple& tuple, AppType app, const std::string& host) const;
    std::vector<Rule> rules_;
};

}  // namespace dpi
