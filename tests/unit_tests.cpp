// unit_tests.cpp - Dependency-free unit tests. Run under -DDPI_SANITIZE=ON
// to prove the parsers never read out of bounds on truncated/random input.
#include <cstdio>
#include <cstring>
#include <random>
#include <string>
#include <thread>
#include <vector>

#include "packet_parser.h"
#include "rule_manager.h"
#include "sni_extractor.h"
#include "thread_safe_queue.h"
#include "types.h"

using namespace dpi;

static int g_failures = 0;
static int g_checks = 0;
#define CHECK(cond)                                                            \
    do {                                                                       \
        ++g_checks;                                                            \
        if (!(cond)) {                                                         \
            ++g_failures;                                                      \
            std::printf("FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond);        \
        }                                                                      \
    } while (0)

namespace {

void put16(std::vector<uint8_t>& v, uint16_t x) {
    v.push_back(static_cast<uint8_t>(x >> 8));
    v.push_back(static_cast<uint8_t>(x));
}
void put24(std::vector<uint8_t>& v, uint32_t x) {
    v.push_back(static_cast<uint8_t>(x >> 16));
    put16(v, static_cast<uint16_t>(x));
}

// Builds a TLS Client Hello. `record_split` > 0 splits the handshake into two
// TLS records after that many handshake bytes.
std::vector<uint8_t> clientHello(const std::string& sni, size_t record_split = 0) {
    std::vector<uint8_t> ext;
    if (!sni.empty()) {
        std::vector<uint8_t> list;
        list.push_back(0);  // host_name
        put16(list, static_cast<uint16_t>(sni.size()));
        list.insert(list.end(), sni.begin(), sni.end());
        put16(ext, 0x000a);  // an unrelated extension first (supported_groups)
        put16(ext, 4);
        put16(ext, 2);
        put16(ext, 0x001d);
        put16(ext, 0x0000);  // server_name
        put16(ext, static_cast<uint16_t>(list.size() + 2));
        put16(ext, static_cast<uint16_t>(list.size()));
        ext.insert(ext.end(), list.begin(), list.end());
    }
    std::vector<uint8_t> body;
    put16(body, 0x0303);
    body.insert(body.end(), 32, 0xAB);  // random
    body.push_back(32);                 // session id
    body.insert(body.end(), 32, 0x11);
    put16(body, 4);
    put16(body, 0x1301);
    put16(body, 0x1302);
    body.push_back(1);
    body.push_back(0);
    put16(body, static_cast<uint16_t>(ext.size()));
    body.insert(body.end(), ext.begin(), ext.end());

    std::vector<uint8_t> hs;
    hs.push_back(0x01);
    put24(hs, static_cast<uint32_t>(body.size()));
    hs.insert(hs.end(), body.begin(), body.end());

    std::vector<uint8_t> out;
    auto record = [&](size_t from, size_t to) {
        out.push_back(0x16);
        put16(out, 0x0301);
        put16(out, static_cast<uint16_t>(to - from));
        out.insert(out.end(), hs.begin() + static_cast<long>(from), hs.begin() + static_cast<long>(to));
    };
    if (record_split > 0 && record_split < hs.size()) {
        record(0, record_split);
        record(record_split, hs.size());
    } else {
        record(0, hs.size());
    }
    return out;
}

std::vector<uint8_t> bytes(const std::string& s) { return std::vector<uint8_t>(s.begin(), s.end()); }

void testTlsSni() {
    std::string host;
    auto ch = clientHello("www.YouTube.com");
    CHECK(extractTlsSni(ch.data(), ch.size(), host) == ExtractResult::Found);
    CHECK(host == "www.youtube.com");

    auto split = clientHello("discord.com", 40);  // Client Hello across two records
    host.clear();
    CHECK(extractTlsSni(split.data(), split.size(), host) == ExtractResult::Found);
    CHECK(host == "discord.com");

    auto none = clientHello("");
    CHECK(extractTlsSni(none.data(), none.size(), host) == ExtractResult::NoHost);

    // Every truncation must report Incomplete, never crash or read past the end.
    for (size_t n = 1; n < ch.size(); ++n) {
        std::vector<uint8_t> cut(ch.begin(), ch.begin() + static_cast<long>(n));  // exact-size heap buffer for ASan
        CHECK(extractTlsSni(cut.data(), cut.size(), host) == ExtractResult::Incomplete);
    }
    auto http = bytes("GET / HTTP/1.1\r\n");
    CHECK(extractTlsSni(http.data(), http.size(), host) == ExtractResult::NotMatched);
}

void testHttpHost() {
    std::string host;
    auto req = bytes("GET /x HTTP/1.1\r\nUser-Agent: t\r\nhOsT:  Example.COM:8080 \r\n\r\n");
    CHECK(extractHttpHost(req.data(), req.size(), host) == ExtractResult::Found);
    CHECK(host == "example.com");
    auto partial = bytes("GET /x HTTP/1.1\r\nUser-Ag");
    CHECK(extractHttpHost(partial.data(), partial.size(), host) == ExtractResult::Incomplete);
    auto nohost = bytes("GET / HTTP/1.0\r\n\r\n");
    CHECK(extractHttpHost(nohost.data(), nohost.size(), host) == ExtractResult::NoHost);
    auto notHttp = bytes("SSH-2.0-OpenSSH_9.6\r\n");
    CHECK(extractHttpHost(notHttp.data(), notHttp.size(), host) == ExtractResult::NotMatched);
    auto shortGet = bytes("GE");
    CHECK(extractHttpHost(shortGet.data(), shortGet.size(), host) == ExtractResult::Incomplete);
}

void testDns() {
    std::vector<uint8_t> q = {0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0};
    for (std::string label : {"api", "twitter", "com"}) {
        q.push_back(static_cast<uint8_t>(label.size()));
        q.insert(q.end(), label.begin(), label.end());
    }
    q.insert(q.end(), {0, 0, 1, 0, 1});
    std::string host;
    CHECK(extractDnsQuery(q.data(), q.size(), host) == ExtractResult::Found);
    CHECK(host == "api.twitter.com");
    for (size_t n = 0; n < q.size(); ++n) {
        std::vector<uint8_t> cut(q.begin(), q.begin() + static_cast<long>(n));
        CHECK(extractDnsQuery(cut.data(), cut.size(), host) != ExtractResult::Found);
    }
}

void testFuzzNoCrash() {
    // Random and mutated inputs: the only requirement is "no crash / no
    // out-of-bounds read" (enforced by AddressSanitizer in the sanitizer build).
    std::mt19937 rng(12345);
    auto seed = clientHello("fuzz.example.org");
    std::string host;
    ParsedPacket parsed;
    for (int iter = 0; iter < 200000; ++iter) {
        std::vector<uint8_t> buf;
        if (iter % 2 == 0) {
            buf = seed;
            int flips = 1 + static_cast<int>(rng() % 8);
            for (int f = 0; f < flips; ++f) buf[rng() % buf.size()] = static_cast<uint8_t>(rng());
            buf.resize(rng() % (buf.size() + 1));
        } else {
            buf.resize(rng() % 300);
            for (auto& b : buf) b = static_cast<uint8_t>(rng());
            if (!buf.empty() && rng() % 2) buf[0] = 0x16;
        }
        extractTlsSni(buf.data(), buf.size(), host);
        extractHttpHost(buf.data(), buf.size(), host);
        extractDnsQuery(buf.data(), buf.size(), host);
        isQuicInitial(buf.data(), buf.size());
        PacketParser::parse(buf.data(), buf.size(), kLinkTypeEthernet, parsed);
        PacketParser::parse(buf.data(), buf.size(), kLinkTypeRaw, parsed);
    }
    CHECK(true);
}

void testParser() {
    // Ethernet + VLAN + IPv4 (with 4 bytes of options) + TCP + 3 byte payload + padding
    std::vector<uint8_t> f(12, 0x00);
    put16(f, 0x8100);
    put16(f, 0x0064);  // VLAN 100
    put16(f, 0x0800);
    std::vector<uint8_t> ip = {0x46, 0, 0, 0, 0, 0, 0x40, 0, 64, 6, 0, 0, 10, 0, 0, 1, 10, 0, 0, 2, 1, 1, 1, 1};
    uint16_t total = static_cast<uint16_t>(24 + 20 + 3);
    ip[2] = static_cast<uint8_t>(total >> 8);
    ip[3] = static_cast<uint8_t>(total);
    f.insert(f.end(), ip.begin(), ip.end());
    std::vector<uint8_t> tcp = {0xC0, 0x00, 0x01, 0xBB, 0, 0, 0, 1, 0, 0, 0, 0, 0x50, 0x18, 0xFF, 0xFF, 0, 0, 0, 0};
    f.insert(f.end(), tcp.begin(), tcp.end());
    f.insert(f.end(), {'a', 'b', 'c'});
    f.insert(f.end(), 10, 0);  // Ethernet padding, must NOT count as payload

    ParsedPacket p;
    CHECK(PacketParser::parse(f.data(), f.size(), kLinkTypeEthernet, p) == ParseStatus::Ok);
    CHECK(p.has_vlan && p.vlan_id == 100);
    CHECK(p.tuple.src_ip == 0x0A000001 && p.tuple.dst_port == 443 && p.tuple.src_port == 0xC000);
    CHECK(p.payload_length == 3);
    CHECK(p.tcp_flags == (kTcpPsh | kTcpAck));

    for (size_t n = 0; n < f.size() - 13; ++n) {
        std::vector<uint8_t> cut(f.begin(), f.begin() + static_cast<long>(n));
        PacketParser::parse(cut.data(), cut.size(), kLinkTypeEthernet, p);
        if (n < 14 + 4 + 24 + 20) CHECK(p.status == ParseStatus::Malformed);
    }
}

void testDomainMatching() {
    CHECK(domainMatches("www.tiktok.com", "tiktok.com"));
    CHECK(domainMatches("tiktok.com", "tiktok.com"));
    CHECK(domainMatches("TikTok.COM.", "*.tiktok.com"));
    CHECK(!domainMatches("nottiktok.com", "tiktok.com"));
    CHECK(!domainMatches("netflix.com", "x.com"));  // the substring bug of the old version
    CHECK(domainMatches("www.facebook.com", "facebook"));
    CHECK(!domainMatches("facebook.evil.net.example", "face"));
    CHECK(hostToAppType("rr5---sn-abc.googlevideo.com") == AppType::YouTube);
    CHECK(hostToAppType("www.google.com") == AppType::Google);
    CHECK(hostToAppType("x.com") == AppType::Twitter);
    CHECK(hostToAppType("netflix.com") == AppType::Netflix);
    CHECK(hostToAppType("myyoutube.com") == AppType::Unknown);
}

void testFiveTuple() {
    FiveTuple t;
    t.src_ip = 0xC0A80164;
    t.dst_ip = 0x8EFAB9CE;
    t.src_port = 50000;
    t.dst_port = 443;
    t.protocol = 6;
    CHECK(t.normalized() == t.reversed().normalized());
    CHECK(flowHash(t) == flowHash(t.reversed()));
    uint32_t ip = 0;
    CHECK(parseIPv4("192.168.1.50", ip) && ip == 0xC0A80132);
    CHECK(!parseIPv4("256.1.1.1", ip));
    CHECK(!parseIPv4("1.2.3", ip));
    CHECK(!parseIPv4("1.2.3.4.5", ip));
    CHECK(ipToString(0xC0A80132) == "192.168.1.50");
}

void testLoadBalancingSpread() {
    // Regression test for the original bug: with 2 LBs x 2 FPs, two FPs got
    // nothing. Every FP must now receive a fair share of flows.
    const uint64_t lbs = 2, fps = 2;
    std::vector<int> hits(lbs * fps, 0);
    std::mt19937 rng(7);
    for (int i = 0; i < 40000; ++i) {
        FiveTuple t;
        t.src_ip = rng();
        t.dst_ip = rng();
        t.src_port = static_cast<uint16_t>(rng());
        t.dst_port = 443;
        t.protocol = 6;
        uint64_t h = flowHash(t);
        uint64_t lb = h % lbs;
        uint64_t fp = lb * fps + (h / lbs) % fps;
        ++hits[fp];
    }
    for (int h : hits) CHECK(h > 9000 && h < 11000);
}

void testRules() {
    RuleManager rm;
    std::string err;
    CHECK(rm.addRule(Action::Block, MatchKind::App, "youtube", err));
    CHECK(rm.addRule(Action::Block, MatchKind::Domain, "facebook.com", err));
    CHECK(rm.addRule(Action::Forward, MatchKind::Domain, "business.facebook.com", err));
    CHECK(rm.addRule(Action::Log, MatchKind::Domain, "github.com", err));
    CHECK(rm.addRule(Action::Block, MatchKind::IP, "192.168.1.50", err));
    CHECK(!rm.addRule(Action::Block, MatchKind::App, "NotAnApp", err));
    CHECK(!rm.addRule(Action::Block, MatchKind::IP, "1.2.3", err));

    FiveTuple t;
    t.src_ip = 0x0A000001;
    t.dst_ip = 0x08080808;
    CHECK(rm.evaluate(t, AppType::YouTube, "www.youtube.com").action == Action::Block);
    CHECK(rm.evaluate(t, AppType::Facebook, "www.facebook.com").action == Action::Block);
    CHECK(rm.evaluate(t, AppType::Facebook, "business.facebook.com").action == Action::Forward);
    CHECK(rm.evaluate(t, AppType::GitHub, "github.com").action == Action::Log);
    CHECK(rm.evaluate(t, AppType::HTTPS, "example.org").action == Action::Forward);
    CHECK(rm.evaluate(t, AppType::HTTPS, "example.org").rule == nullptr);
    t.dst_ip = 0xC0A80132;  // blocked IP as destination
    CHECK(rm.evaluate(t, AppType::Unknown, "").action == Action::Block);
}

void testQueue() {
    ThreadSafeQueue<int> q(8);
    const int producers = 4, per = 10000;
    std::vector<std::thread> threads;
    for (int p = 0; p < producers; ++p)
        threads.emplace_back([&q] {
            for (int i = 0; i < per; ++i) q.push(1);
        });
    long long sum = 0;
    std::thread consumer([&] {
        while (auto v = q.pop()) sum += *v;
    });
    for (auto& t : threads) t.join();
    q.close();
    consumer.join();  // must not hang: close() wakes the blocked consumer
    CHECK(sum == producers * per);
    CHECK(!q.push(1));  // closed queues reject pushes
}

}  // namespace

int main() {
    testTlsSni();
    testHttpHost();
    testDns();
    testParser();
    testDomainMatching();
    testFiveTuple();
    testLoadBalancingSpread();
    testRules();
    testQueue();
    testFuzzNoCrash();
    std::printf("%d checks, %d failures\n", g_checks, g_failures);
    return g_failures == 0 ? 0 : 1;
}
