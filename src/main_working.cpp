// Working DPI Engine - with Deep HTTP Inspection
#include <iostream>
#include <fstream>
#include <unordered_map>
#include <vector>
#include <iomanip>
#include <unordered_set>
#include <algorithm>
#include <sstream>

#include "pcap_reader.h"
#include "packet_parser.h"
#include "sni_extractor.h"
#include "http_inspector.h"
#include "types.h"

using namespace PacketAnalyzer;
using namespace DPI;

// ============================================================================
// Flow - per-connection state
// ============================================================================
struct Flow {
    FiveTuple     tuple;
    AppType       app_type = AppType::UNKNOWN;
    std::string   sni;           // SNI (TLS) or Host (HTTP)
    uint64_t      packets = 0;
    uint64_t      bytes   = 0;
    bool          blocked = false;

    // Deep HTTP Inspection data
    HTTPInspection http;
};

// ============================================================================
// BlockingRules
// ============================================================================
class BlockingRules {
public:
    std::unordered_set<uint32_t>    blocked_ips;
    std::unordered_set<AppType>     blocked_apps;
    std::vector<std::string>        blocked_domains;   // substring match on SNI/Host
    std::vector<std::string>        blocked_paths;     // substring match on URL path
    std::vector<std::string>        blocked_useragents;// substring match on User-Agent

    void blockIP(const std::string& ip) {
        blocked_ips.insert(parseIP(ip));
        std::cout << "[Rules] Blocked IP: " << ip << "\n";
    }

    void blockApp(const std::string& app) {
        for (int i = 0; i < static_cast<int>(AppType::APP_COUNT); i++) {
            if (appTypeToString(static_cast<AppType>(i)) == app) {
                blocked_apps.insert(static_cast<AppType>(i));
                std::cout << "[Rules] Blocked app: " << app << "\n";
                return;
            }
        }
        std::cerr << "[Rules] Unknown app: " << app << "\n";
    }

    void blockDomain(const std::string& domain) {
        blocked_domains.push_back(domain);
        std::cout << "[Rules] Blocked domain: " << domain << "\n";
    }

    void blockPath(const std::string& path) {
        blocked_paths.push_back(path);
        std::cout << "[Rules] Blocked URL path: " << path << "\n";
    }

    void blockUserAgent(const std::string& ua) {
        blocked_useragents.push_back(ua);
        std::cout << "[Rules] Blocked User-Agent: " << ua << "\n";
    }

    bool isBlocked(uint32_t src_ip, AppType app,
                   const std::string& sni, const HTTPInspection& http) const {
        // IP blacklist
        if (blocked_ips.count(src_ip)) return true;
        // App blacklist
        if (blocked_apps.count(app)) return true;
        // Domain / SNI blacklist
        for (const auto& dom : blocked_domains) {
            if (!sni.empty() && sni.find(dom) != std::string::npos) return true;
        }
        // URL path blacklist
        for (const auto& p : blocked_paths) {
            if (!http.path.empty() && http.path.find(p) != std::string::npos) return true;
        }
        // User-Agent blacklist
        for (const auto& ua : blocked_useragents) {
            if (!http.user_agent.empty() &&
                http.user_agent.find(ua) != std::string::npos) return true;
        }
        return false;
    }

private:
    static uint32_t parseIP(const std::string& ip) {
        uint32_t result = 0;
        int octet = 0, shift = 0;
        for (char c : ip) {
            if (c == '.') { result |= (octet << shift); shift += 8; octet = 0; }
            else if (c >= '0' && c <= '9') octet = octet * 10 + (c - '0');
        }
        return result | (octet << shift);
    }
};

// ============================================================================
// Usage
// ============================================================================
void printUsage(const char* prog) {
    std::cout << R"(
DPI Engine - Deep Packet Inspection System (with Deep HTTP Inspection)
======================================================================

Usage: )" << prog << R"( <input.pcap> <output.pcap> [options]

Options:
  --block-ip <ip>           Block traffic from source IP
  --block-app <app>         Block application (YouTube, Facebook, etc.)
  --block-domain <dom>      Block domain / SNI (substring match)
  --block-path <path>       Block HTTP URL path (substring match)
  --block-useragent <ua>    Block HTTP User-Agent (substring match)

Examples:
  )" << prog << R"( capture.pcap filtered.pcap --block-app YouTube
  )" << prog << R"( capture.pcap filtered.pcap --block-path /api/admin
  )" << prog << R"( capture.pcap filtered.pcap --block-useragent curl
)";
}

// ============================================================================
// Helper: compute TCP payload from raw packet
// ============================================================================
static const uint8_t* getTCPPayload(const RawPacket& raw, size_t& payload_len) {
    if (raw.data.size() < 15) return nullptr;

    size_t payload_offset = 14; // Ethernet header
    uint8_t ip_ihl = raw.data[14] & 0x0F;
    payload_offset += ip_ihl * 4;

    if (payload_offset + 13 > raw.data.size()) return nullptr;

    uint8_t tcp_data_offset = (raw.data[payload_offset + 12] >> 4) & 0x0F;
    payload_offset += tcp_data_offset * 4;

    if (payload_offset >= raw.data.size()) return nullptr;

    payload_len = raw.data.size() - payload_offset;
    return raw.data.data() + payload_offset;
}

// ============================================================================
// Helper: print a truncated string (for report display)
// ============================================================================
static std::string truncate(const std::string& s, size_t max_len = 50) {
    if (s.size() <= max_len) return s;
    return s.substr(0, max_len - 3) + "...";
}

// ============================================================================
// main
// ============================================================================
int main(int argc, char* argv[]) {
    if (argc < 3) {
        printUsage(argv[0]);
        return 1;
    }

    std::string input_file  = argv[1];
    std::string output_file = argv[2];

    BlockingRules rules;

    // Parse options
    for (int i = 3; i < argc; i++) {
        std::string arg = argv[i];
        if      (arg == "--block-ip"        && i + 1 < argc) rules.blockIP(argv[++i]);
        else if (arg == "--block-app"       && i + 1 < argc) rules.blockApp(argv[++i]);
        else if (arg == "--block-domain"    && i + 1 < argc) rules.blockDomain(argv[++i]);
        else if (arg == "--block-path"      && i + 1 < argc) rules.blockPath(argv[++i]);
        else if (arg == "--block-useragent" && i + 1 < argc) rules.blockUserAgent(argv[++i]);
        else {
            std::cerr << "[Warn] Unknown option: " << arg << "\n";
        }
    }

    std::cout << "\n";
    std::cout << "╔══════════════════════════════════════════════════════════════╗\n";
    std::cout << "║           DPI ENGINE v2.0 - Deep HTTP Inspection             ║\n";
    std::cout << "╚══════════════════════════════════════════════════════════════╝\n\n";

    // Open input PCAP
    PcapReader reader;
    if (!reader.open(input_file)) return 1;

    // Open output PCAP
    std::ofstream output(output_file, std::ios::binary);
    if (!output.is_open()) {
        std::cerr << "Error: Cannot open output file: " << output_file << "\n";
        return 1;
    }

    // Write PCAP global header
    const auto& header = reader.getGlobalHeader();
    output.write(reinterpret_cast<const char*>(&header), sizeof(header));

    // Flow table: FiveTuple → Flow
    std::unordered_map<FiveTuple, Flow, FiveTupleHash> flows;

    // Statistics
    uint64_t total_packets = 0;
    uint64_t forwarded     = 0;
    uint64_t dropped       = 0;
    uint64_t http_requests  = 0;
    uint64_t http_responses = 0;
    std::unordered_map<AppType, uint64_t> app_stats;

    RawPacket    raw;
    ParsedPacket parsed;

    std::cout << "[DPI] Processing packets...\n";

    while (reader.readNextPacket(raw)) {
        total_packets++;

        if (!PacketParser::parse(raw, parsed)) continue;
        if (!parsed.has_ip || (!parsed.has_tcp && !parsed.has_udp)) continue;

        // ---- Build five-tuple ----
        auto parseIPAddr = [](const std::string& ip) -> uint32_t {
            uint32_t result = 0;
            int octet = 0, shift = 0;
            for (char c : ip) {
                if (c == '.') { result |= (octet << shift); shift += 8; octet = 0; }
                else if (c >= '0' && c <= '9') octet = octet * 10 + (c - '0');
            }
            return result | (octet << shift);
        };

        FiveTuple tuple;
        tuple.src_ip   = parseIPAddr(parsed.src_ip);
        tuple.dst_ip   = parseIPAddr(parsed.dest_ip);
        tuple.src_port = parsed.src_port;
        tuple.dst_port = parsed.dest_port;
        tuple.protocol = parsed.protocol;

        Flow& flow = flows[tuple];
        if (flow.packets == 0) flow.tuple = tuple;
        flow.packets++;
        flow.bytes += raw.data.size();

        // ---- TLS SNI extraction (HTTPS, port 443) ----
        if (!parsed.has_tcp) goto classify_dns;

        if ((flow.app_type == AppType::UNKNOWN || flow.app_type == AppType::HTTPS) &&
            flow.sni.empty() && parsed.dest_port == 443)
        {
            size_t plen = 0;
            const uint8_t* pdata = getTCPPayload(raw, plen);
            if (pdata && plen > 5) {
                auto sni = SNIExtractor::extract(pdata, plen);
                if (sni) {
                    flow.sni      = *sni;
                    flow.app_type = sniToAppType(*sni);
                }
            }
        }

        // ---- Deep HTTP Inspection (port 80 outbound - request) ----
        if (parsed.has_tcp && parsed.dest_port == 80) {
            size_t plen = 0;
            const uint8_t* pdata = getTCPPayload(raw, plen);
            if (pdata && plen > 0 && HTTPInspector::isHTTPRequest(pdata, plen)) {
                auto req = HTTPInspector::extractRequest(pdata, plen);
                if (req) {
                    http_requests++;
                    // Only update if not already set (first request wins per flow)
                    if (!flow.http.has_request) {
                        flow.http.has_request       = true;
                        flow.http.method            = req->method;
                        flow.http.path              = req->path;
                        flow.http.user_agent        = req->user_agent;
                        flow.http.referer           = req->referer;
                        flow.http.cookie            = req->cookie;
                        flow.http.req_content_type  = req->content_type;
                        flow.http.authorization     = req->authorization;
                        flow.http.content_length    = req->content_length;
                        flow.http.req_body_preview  = req->body_preview;
                    }
                    // Host → SNI / app classification
                    if (flow.sni.empty() && !req->host.empty()) {
                        flow.sni      = req->host;
                        flow.app_type = sniToAppType(req->host);
                    }
                }
            }
        }

        // ---- Deep HTTP Inspection (port 80 inbound - response) ----
        if (parsed.has_tcp && parsed.src_port == 80) {
            size_t plen = 0;
            const uint8_t* pdata = getTCPPayload(raw, plen);
            if (pdata && plen > 0 && HTTPInspector::isHTTPResponse(pdata, plen)) {
                auto res = HTTPInspector::extractResponse(pdata, plen);
                if (res) {
                    http_responses++;
                    if (!flow.http.has_response) {
                        flow.http.has_response      = true;
                        flow.http.status_code       = res->status_code;
                        flow.http.status_text       = res->status_text;
                        flow.http.server            = res->server;
                        flow.http.res_content_type  = res->content_type;
                        flow.http.location          = res->location;
                        flow.http.res_body_preview  = res->body_preview;
                    }
                }
            }
        }

        // ---- DNS classification ----
        classify_dns:
        if (flow.app_type == AppType::UNKNOWN &&
            (parsed.dest_port == 53 || parsed.src_port == 53)) {
            flow.app_type = AppType::DNS;
        }

        // ---- Port-based fallback ----
        if (flow.app_type == AppType::UNKNOWN) {
            if      (parsed.dest_port == 443) flow.app_type = AppType::HTTPS;
            else if (parsed.dest_port == 80)  flow.app_type = AppType::HTTP;
        }

        // ---- Check blocking rules ----
        if (!flow.blocked) {
            flow.blocked = rules.isBlocked(tuple.src_ip, flow.app_type,
                                           flow.sni, flow.http);
            if (flow.blocked) {
                std::cout << "[BLOCKED] " << parsed.src_ip << " -> " << parsed.dest_ip;
                std::cout << " | App: " << appTypeToString(flow.app_type);
                if (!flow.sni.empty())
                    std::cout << " | Host: " << flow.sni;
                if (!flow.http.method.empty())
                    std::cout << " | " << flow.http.method << " " << truncate(flow.http.path, 40);
                if (!flow.http.user_agent.empty())
                    std::cout << " | UA: " << truncate(flow.http.user_agent, 30);
                std::cout << "\n";
            }
        }

        app_stats[flow.app_type]++;

        // ---- Forward or drop ----
        if (flow.blocked) {
            dropped++;
        } else {
            forwarded++;
            PcapPacketHeader pkt_hdr;
            pkt_hdr.ts_sec   = raw.header.ts_sec;
            pkt_hdr.ts_usec  = raw.header.ts_usec;
            pkt_hdr.incl_len = raw.data.size();
            pkt_hdr.orig_len = raw.data.size();
            output.write(reinterpret_cast<const char*>(&pkt_hdr), sizeof(pkt_hdr));
            output.write(reinterpret_cast<const char*>(raw.data.data()), raw.data.size());
        }
    }

    reader.close();
    output.close();

    // =========================================================================
    // REPORT
    // =========================================================================
    std::cout << "\n";
    std::cout << "╔══════════════════════════════════════════════════════════════╗\n";
    std::cout << "║                      PROCESSING REPORT                       ║\n";
    std::cout << "╠══════════════════════════════════════════════════════════════╣\n";
    std::cout << "║ Total Packets:      " << std::setw(10) << total_packets     << "                             ║\n";
    std::cout << "║ Forwarded:          " << std::setw(10) << forwarded         << "                             ║\n";
    std::cout << "║ Dropped:            " << std::setw(10) << dropped           << "                             ║\n";
    std::cout << "║ Active Flows:       " << std::setw(10) << flows.size()      << "                             ║\n";
    std::cout << "║ HTTP Requests:      " << std::setw(10) << http_requests     << "                             ║\n";
    std::cout << "║ HTTP Responses:     " << std::setw(10) << http_responses    << "                             ║\n";
    std::cout << "╠══════════════════════════════════════════════════════════════╣\n";
    std::cout << "║                    APPLICATION BREAKDOWN                     ║\n";
    std::cout << "╠══════════════════════════════════════════════════════════════╣\n";

    std::vector<std::pair<AppType, uint64_t>> sorted_apps(app_stats.begin(), app_stats.end());
    std::sort(sorted_apps.begin(), sorted_apps.end(),
              [](const auto& a, const auto& b) { return a.second > b.second; });

    for (const auto& [app, count] : sorted_apps) {
        double pct     = 100.0 * count / total_packets;
        int    bar_len = static_cast<int>(pct / 5);
        std::string bar(bar_len, '#');
        std::cout << "║ " << std::setw(15) << std::left  << appTypeToString(app)
                  << std::setw(8)  << std::right << count
                  << " " << std::setw(5) << std::fixed << std::setprecision(1) << pct << "% "
                  << std::setw(20) << std::left  << bar << "  ║\n";
    }
    std::cout << "╚══════════════════════════════════════════════════════════════╝\n";

    // ---- Detected Domains / SNIs ----
    std::cout << "\n[Detected Hosts / Domains]\n";
    std::cout << std::string(64, '-') << "\n";
    std::unordered_map<std::string, AppType> unique_snis;
    for (const auto& [t, f] : flows) {
        if (!f.sni.empty()) unique_snis[f.sni] = f.app_type;
    }
    for (const auto& [sni, app] : unique_snis) {
        std::cout << "  " << std::setw(40) << std::left << sni
                  << " → " << appTypeToString(app) << "\n";
    }

    // ---- Deep HTTP Inspection Report ----
    std::cout << "\n[Deep HTTP Inspection Report]\n";
    std::cout << std::string(64, '-') << "\n";

    bool any_http = false;
    for (const auto& [t, f] : flows) {
        if (!f.http.has_request && !f.http.has_response) continue;
        any_http = true;

        std::cout << "\n  Flow: " << f.tuple.toString() << "\n";
        if (!f.sni.empty())
            std::cout << "    Host       : " << f.sni << "\n";

        if (f.http.has_request) {
            std::cout << "    Method     : " << f.http.method << "\n";
            std::cout << "    Path       : " << truncate(f.http.path, 60) << "\n";
            if (!f.http.user_agent.empty())
                std::cout << "    User-Agent : " << truncate(f.http.user_agent, 60) << "\n";
            if (!f.http.referer.empty())
                std::cout << "    Referer    : " << truncate(f.http.referer, 60) << "\n";
            if (!f.http.req_content_type.empty())
                std::cout << "    Req C-Type : " << f.http.req_content_type << "\n";
            if (f.http.content_length >= 0)
                std::cout << "    Req C-Len  : " << f.http.content_length << " bytes\n";
            if (!f.http.cookie.empty())
                std::cout << "    Cookie     : " << truncate(f.http.cookie, 50) << "\n";
            if (!f.http.req_body_preview.empty())
                std::cout << "    Req Body   : " << truncate(f.http.req_body_preview, 60) << "\n";
        }

        if (f.http.has_response) {
            std::cout << "    Status     : " << f.http.status_code
                      << " " << f.http.status_text
                      << " [" << HTTPInspector::statusCategory(f.http.status_code) << "]\n";
            if (!f.http.server.empty())
                std::cout << "    Server     : " << f.http.server << "\n";
            if (!f.http.res_content_type.empty())
                std::cout << "    Res C-Type : " << f.http.res_content_type << "\n";
            if (!f.http.location.empty())
                std::cout << "    Location   : " << f.http.location << "\n";
            if (!f.http.res_body_preview.empty())
                std::cout << "    Res Body   : " << truncate(f.http.res_body_preview, 60) << "\n";
        }
        std::cout << "    Blocked    : " << (f.blocked ? "YES ⛔" : "No") << "\n";
    }

    if (!any_http) {
        std::cout << "  (No plain HTTP/1.x traffic detected in this capture)\n";
    }

    std::cout << "\nOutput written to: " << output_file << "\n";
    return 0;
}
