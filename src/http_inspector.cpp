#include "http_inspector.h"
#include <cstring>
#include <algorithm>
#include <cctype>
#include <sstream>

namespace DPI {

// ============================================================================
// Static constants
// ============================================================================

const char* HTTPInspector::HTTP_METHODS[] = {
    "GET ", "POST", "PUT ", "HEAD", "DELE", "PATC", "OPTI", "TRAC", "CONN",
    nullptr
};

// ============================================================================
// Private helpers
// ============================================================================

std::string HTTPInspector::toLower(const std::string& s) {
    std::string result = s;
    std::transform(result.begin(), result.end(), result.begin(),
                   [](unsigned char c) { return std::tolower(c); });
    return result;
}

std::string HTTPInspector::trim(const std::string& s) {
    size_t start = s.find_first_not_of(" \t\r\n");
    if (start == std::string::npos) return "";
    size_t end = s.find_last_not_of(" \t\r\n");
    return s.substr(start, end - start + 1);
}

bool HTTPInspector::isTextContent(const std::string& content_type) {
    if (content_type.empty()) return true; // Assume text if unknown
    std::string lower = toLower(content_type);
    return (lower.find("text/") != std::string::npos   ||
            lower.find("json")  != std::string::npos   ||
            lower.find("xml")   != std::string::npos   ||
            lower.find("html")  != std::string::npos   ||
            lower.find("form")  != std::string::npos);
}

// Parse headers starting at 'start' offset of 'raw' string.
// Fills out_headers map with lowercase-key → trimmed-value.
// Returns the byte offset of the first body byte (after \r\n\r\n).
// Returns std::string::npos if the header section is not terminated.
size_t HTTPInspector::parseHeaders(
    const std::string& raw,
    size_t start,
    std::unordered_map<std::string, std::string>& out_headers)
{
    size_t pos = start;
    size_t body_start = std::string::npos;

    while (pos < raw.size()) {
        // Look for end of line
        size_t eol = raw.find("\r\n", pos);
        if (eol == std::string::npos) {
            eol = raw.find('\n', pos);
            if (eol == std::string::npos) break;
        }

        std::string line = raw.substr(pos, eol - pos);

        // Blank line == end of headers
        if (line.empty() || line == "\r") {
            // Advance past the \r\n (or \n)
            body_start = (raw[eol] == '\r' && eol + 1 < raw.size() && raw[eol + 1] == '\n')
                         ? eol + 2
                         : eol + 1;
            break;
        }

        // Parse "Key: Value"
        size_t colon = line.find(':');
        if (colon != std::string::npos) {
            std::string key = toLower(trim(line.substr(0, colon)));
            std::string val = trim(line.substr(colon + 1));
            out_headers[key] = val;
        }

        pos = (raw[eol] == '\r' && eol + 1 < raw.size() && raw[eol + 1] == '\n')
              ? eol + 2
              : eol + 1;
    }

    return body_start;
}

std::string HTTPInspector::statusCategory(int code) {
    if (code >= 100 && code < 200) return "Informational";
    if (code >= 200 && code < 300) return "Success";
    if (code >= 300 && code < 400) return "Redirect";
    if (code >= 400 && code < 500) return "Client Error";
    if (code >= 500 && code < 600) return "Server Error";
    return "Unknown";
}

// ============================================================================
// isHTTPRequest / isHTTPResponse
// ============================================================================

bool HTTPInspector::isHTTPRequest(const uint8_t* payload, size_t length) {
    if (length < MIN_REQUEST_LEN) return false;
    for (int i = 0; HTTP_METHODS[i] != nullptr; i++) {
        if (std::memcmp(payload, HTTP_METHODS[i], 4) == 0) return true;
    }
    return false;
}

bool HTTPInspector::isHTTPResponse(const uint8_t* payload, size_t length) {
    if (length < MIN_RESPONSE_LEN) return false;
    // HTTP responses start with "HTTP/"
    return std::memcmp(payload, "HTTP/", 5) == 0;
}

// ============================================================================
// extractRequest
// ============================================================================

std::optional<HTTPRequest> HTTPInspector::extractRequest(
    const uint8_t* payload, size_t length)
{
    if (!isHTTPRequest(payload, length)) return std::nullopt;

    // Convert payload to string for easier manipulation
    std::string raw(reinterpret_cast<const char*>(payload), length);

    // --- Parse request line ---
    size_t first_eol = raw.find("\r\n");
    if (first_eol == std::string::npos) {
        first_eol = raw.find('\n');
        if (first_eol == std::string::npos) return std::nullopt;
    }

    std::string request_line = raw.substr(0, first_eol);

    // Tokenise: METHOD SP path SP version
    std::istringstream rl_stream(request_line);
    HTTPRequest req;
    rl_stream >> req.method >> req.path >> req.version;

    if (req.method.empty() || req.path.empty()) return std::nullopt;

    // --- Parse headers ---
    size_t headers_start = (raw[first_eol] == '\r') ? first_eol + 2 : first_eol + 1;
    size_t body_start = parseHeaders(raw, headers_start, req.headers);

    // --- Populate well-known fields from header map ---
    auto getHeader = [&](const std::string& key) -> std::string {
        auto it = req.headers.find(key);
        return (it != req.headers.end()) ? it->second : "";
    };

    req.host          = getHeader("host");
    req.user_agent    = getHeader("user-agent");
    req.content_type  = getHeader("content-type");
    req.referer       = getHeader("referer");
    req.cookie        = getHeader("cookie");
    req.accept        = getHeader("accept");
    req.authorization = getHeader("authorization");

    std::string cl_str = getHeader("content-length");
    if (!cl_str.empty()) {
        try { req.content_length = std::stoi(cl_str); } catch (...) {}
    }

    // --- Body preview (only for text content) ---
    if (body_start != std::string::npos && body_start < raw.size()) {
        std::string ct = req.content_type.empty()
                         ? getHeader("content-type")
                         : req.content_type;
        if (isTextContent(ct)) {
            size_t preview_len = std::min(MAX_BODY_PREVIEW, raw.size() - body_start);
            req.body_preview = raw.substr(body_start, preview_len);
        }
    }

    return req;
}

// ============================================================================
// extractResponse
// ============================================================================

std::optional<HTTPResponse> HTTPInspector::extractResponse(
    const uint8_t* payload, size_t length)
{
    if (!isHTTPResponse(payload, length)) return std::nullopt;

    std::string raw(reinterpret_cast<const char*>(payload), length);

    // --- Parse status line ---
    size_t first_eol = raw.find("\r\n");
    if (first_eol == std::string::npos) {
        first_eol = raw.find('\n');
        if (first_eol == std::string::npos) return std::nullopt;
    }

    std::string status_line = raw.substr(0, first_eol);

    // Tokenise: version SP status_code SP reason_phrase
    std::istringstream sl_stream(status_line);
    HTTPResponse res;
    std::string code_str;
    sl_stream >> res.version >> code_str;

    // Remainder of line is reason phrase
    std::getline(sl_stream, res.status_text);
    res.status_text = trim(res.status_text);

    if (code_str.empty()) return std::nullopt;
    try { res.status_code = std::stoi(code_str); } catch (...) { return std::nullopt; }

    // --- Parse headers ---
    size_t headers_start = (raw[first_eol] == '\r') ? first_eol + 2 : first_eol + 1;
    size_t body_start = parseHeaders(raw, headers_start, res.headers);

    // --- Populate well-known fields ---
    auto getHeader = [&](const std::string& key) -> std::string {
        auto it = res.headers.find(key);
        return (it != res.headers.end()) ? it->second : "";
    };

    res.content_type   = getHeader("content-type");
    res.server         = getHeader("server");
    res.location       = getHeader("location");
    res.set_cookie     = getHeader("set-cookie");

    std::string cl_str = getHeader("content-length");
    if (!cl_str.empty()) {
        try { res.content_length = std::stoi(cl_str); } catch (...) {}
    }

    // --- Body preview (only for text content) ---
    if (body_start != std::string::npos && body_start < raw.size()) {
        if (isTextContent(res.content_type)) {
            size_t preview_len = std::min(MAX_BODY_PREVIEW, raw.size() - body_start);
            res.body_preview = raw.substr(body_start, preview_len);
            // Remove any trailing null bytes that come from PCAP padding
            while (!res.body_preview.empty() && res.body_preview.back() == '\0') {
                res.body_preview.pop_back();
            }
        }
    }

    return res;
}

} // namespace DPI
