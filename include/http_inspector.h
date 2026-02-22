#ifndef HTTP_INSPECTOR_H
#define HTTP_INSPECTOR_H

#include <string>
#include <cstdint>
#include <optional>
#include <unordered_map>

namespace DPI {

// ============================================================================
// HTTPRequest - Fully parsed HTTP/1.x request
// ============================================================================
//
// Example request parsed:
//   GET /api/v1/users?page=1 HTTP/1.1\r\n
//   Host: example.com\r\n
//   User-Agent: Mozilla/5.0 ...\r\n
//   Accept: application/json\r\n
//   Cookie: session=abc123\r\n
//   \r\n
//
// ============================================================================
struct HTTPRequest {
    // Request Line
    std::string method;         // GET, POST, PUT, DELETE, HEAD, OPTIONS, PATCH
    std::string path;           // /api/v1/users?page=1
    std::string version;        // HTTP/1.0 or HTTP/1.1

    // Key Headers (also in headers map below)
    std::string host;           // Host header value
    std::string user_agent;     // User-Agent header value
    std::string content_type;   // Content-Type header value
    std::string referer;        // Referer header value
    std::string cookie;         // Cookie header value
    std::string accept;         // Accept header value
    std::string authorization;  // Authorization header (type + credentials)
    int         content_length = -1; // Content-Length (-1 if not present)

    // All headers as a case-insensitive map (lowercase keys)
    std::unordered_map<std::string, std::string> headers;

    // Body preview (first 256 bytes of body, if any)
    std::string body_preview;
};

// ============================================================================
// HTTPResponse - Fully parsed HTTP/1.x response
// ============================================================================
//
// Example response parsed:
//   HTTP/1.1 200 OK\r\n
//   Content-Type: application/json\r\n
//   Content-Length: 348\r\n
//   Server: nginx/1.18.0\r\n
//   \r\n
//   {"data": [...]}
//
// ============================================================================
struct HTTPResponse {
    // Status Line
    std::string version;        // HTTP/1.0 or HTTP/1.1
    int         status_code = 0; // 200, 301, 404, 500, etc.
    std::string status_text;    // OK, Not Found, Internal Server Error, etc.

    // Key Headers
    std::string content_type;   // Content-Type: application/json
    std::string server;         // Server: nginx
    std::string location;       // Location: (for redirects)
    std::string set_cookie;     // Set-Cookie: header (first one)
    int         content_length = -1; // Content-Length (-1 if not present)

    // All headers as a case-insensitive map (lowercase keys)
    std::unordered_map<std::string, std::string> headers;

    // Body preview (first 256 bytes of body, if non-binary)
    std::string body_preview;
};

// ============================================================================
// HTTPInspector - Deep HTTP/1.x packet inspection
// ============================================================================
//
// Provides full parsing of HTTP/1.x requests and responses from raw TCP
// payload bytes. Both methods return std::nullopt if the payload does not
// appear to be an HTTP message of the expected type.
//
// Usage:
//   auto req = HTTPInspector::extractRequest(payload, len);
//   if (req) {
//       // req->method, req->path, req->user_agent, req->headers, ...
//   }
//
//   auto res = HTTPInspector::extractResponse(payload, len);
//   if (res) {
//       // res->status_code, res->content_type, res->body_preview, ...
//   }
//
// ============================================================================
class HTTPInspector {
public:
    // Parse a full HTTP/1.x request from TCP payload bytes.
    // Returns nullopt if the payload is not an HTTP request.
    static std::optional<HTTPRequest> extractRequest(
        const uint8_t* payload, size_t length);

    // Parse a full HTTP/1.x response from TCP payload bytes.
    // Returns nullopt if the payload is not an HTTP response.
    static std::optional<HTTPResponse> extractResponse(
        const uint8_t* payload, size_t length);

    // Quick checks (no full parse overhead)
    static bool isHTTPRequest(const uint8_t* payload, size_t length);
    static bool isHTTPResponse(const uint8_t* payload, size_t length);

    // Convert status code to a human-readable category
    static std::string statusCategory(int code);

private:
    // Maximum body preview length (bytes)
    static constexpr size_t MAX_BODY_PREVIEW = 256;

    // Minimum sizes
    static constexpr size_t MIN_REQUEST_LEN  = 14; // "GET / HTTP/1.0"
    static constexpr size_t MIN_RESPONSE_LEN = 15; // "HTTP/1.0 200 OK"

    // Known HTTP methods (first 4 chars checked for fast matching)
    static const char* HTTP_METHODS[];

    // Parse a sequence of headers from a string_view into a map.
    // Returns the byte offset immediately after the blank line (\r\n\r\n).
    // Returns std::string::npos if no blank line is found.
    static size_t parseHeaders(
        const std::string& raw,
        size_t start,
        std::unordered_map<std::string, std::string>& out_headers);

    // Lowercase a string (for case-insensitive header lookup)
    static std::string toLower(const std::string& s);

    // Trim leading/trailing whitespace from a string
    static std::string trim(const std::string& s);

    // Check if content-type represents text (safe to store body preview)
    static bool isTextContent(const std::string& content_type);
};

} // namespace DPI

#endif // HTTP_INSPECTOR_H
