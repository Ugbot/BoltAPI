/**
 * Coroutine-based Unified HTTP Server
 *
 * Implements the Seastar-inspired architecture:
 * - 1-2 I/O threads dispatch events
 * - N worker threads execute coroutines
 * - Coroutines yield on blocking I/O
 *
 * This is the new architecture that replaces the N-threads-N-event-loops model.
 *
 * Features:
 * - HTTP/2 over TLS (h2) via ALPN
 * - HTTP/1.1 over TLS via ALPN
 * - HTTP/1.1 cleartext
 * - Zero-allocation per-request (using pre-allocated coroutine pools)
 * - True async with chained coroutines
 */

#pragma once

#include "boltapi/core/coro_task.h"
#include "boltapi/core/worker_pool.h"
#include "boltapi/net/coro_tcp_listener.h"
#include "boltapi/net/io_dispatcher.h"
#include "boltapi/net/tls_context.h"
#include "boltapi/net/coro_tls_socket.h"
#include "boltapi/server/drain_gate.h"
#include "boltapi/server/parked_reads.h"
#include "boltapi/http/dispatch_task.h"
#include "boltapi/http/fixed_stream_limits.h"
#include "boltapi/http/http1_parser.h"
#include "boltapi/http/http1_connection.h"
#include "boltapi/http/http2_connection.h"
#include "boltapi/http/response_headers.h"
#include "boltapi/http/sse.h"
#include "boltapi/http/websocket.h"
#include "boltapi/http/websocket_parser.h"
#include <atomic>
#include <cassert>
#include <condition_variable>
#include <csignal>
#include <deque>
#include <cstdint>
#include <functional>
#include <memory>
#include <mutex>
#include <string>
#include <string_view>
#include <unordered_map>
#include <vector>

namespace bolt::api {
namespace http {

/**
 * Server shutdown state for graceful shutdown support
 */
enum class CoroShutdownState {
    RUNNING,    // Normal operation
    DRAINING,   // Not accepting new connections, waiting for in-flight to complete
    STOPPED     // Fully stopped
};

/**
 * Ultra-fast callback for maximum performance HTTP/1.1 handling.
 * 
 * This callback writes directly to a pre-allocated buffer with zero allocations.
 * Best for benchmarks and high-throughput scenarios.
 * 
 * @param view Zero-copy request view
 * @param out_buffer Pre-allocated output buffer
 * @param out_size Size of output buffer
 * @return Number of bytes written to out_buffer, or -1 on error
 */
using CoroUltraFastCallback = Http1Connection::UltraFastCallback;

/**
 * HTTP Request Handler (coroutine version)
 *
 * Handler receives request details and returns a task that produces the response.
 *
 * ZERO-COPY: method/path/body and every header name/value are std::string_view
 * pointing into the per-request parse buffer (the connection read buffer, which
 * lives in the connection coroutine frame and stays alive — suspended — across
 * the worker-thread handler hop and until the response is written). The header
 * set is a fixed-capacity, allocation-free array (no unordered_map, no per-field
 * std::string). See coro_unified_server.cpp for the full lifetime argument.
 *
 * The HTTP/2 path cannot guarantee that its decoded HPACK strings outlive the
 * handler the way the H1 read buffer does, so it owns its backing storage in a
 * small per-request arena (CoroHttpRequest::owned_storage_) and points the views
 * at that. H1 leaves owned_storage_ empty (truly zero-copy).
 */
struct CoroHttpHeaderView {
    std::string_view name;
    std::string_view value;
};

struct CoroHttpRequest {
    // Matches Http1RequestView::MAX_HEADERS so the H1 fast path and the
    // dispatch path share the same bound (also caps H2 header fan-out).
    static constexpr size_t MAX_HEADERS = 64;

    std::string_view method;
    std::string_view path;
    // Raw query string (without leading '?'). Populated by the H1 parser (split
    // at '?'), the H2 connection (split from :path), and the H3 dispatch path.
    // Empty when the request had no query string. Read by Request::query()/
    // query_param(). H1 used to split req.path at '?' on every read, but the
    // H1 parser strips '?...' from the path before view capture, so the split
    // never found anything — fixed by carrying the query through explicitly.
    std::string_view query;
    std::string_view body;
    // The connection's socket, for a handler that watches for the peer leaving.
    // -1 where no socket exists (HTTP/3, tests). Never read or write it.
    int client_fd = -1;

    CoroHttpHeaderView headers[MAX_HEADERS];
    size_t header_count = 0;

    // ASCII case-insensitive header lookup (linear scan — few headers, this is
    // branch-light and cache-friendly vs. an unordered_map probe). Returns a
    // null/empty view when the header is absent. `found` is set when provided.
    std::string_view find_header(std::string_view name,
                                 bool* found = nullptr) const noexcept {
        for (size_t i = 0; i < header_count; ++i) {
            if (iequals_ci(headers[i].name, name)) {
                if (found) *found = true;
                return headers[i].value;
            }
        }
        if (found) *found = false;
        return std::string_view{};
    }

    bool has_header(std::string_view name) const noexcept {
        bool f = false;
        (void)find_header(name, &f);
        return f;
    }

    // Append a header view; silently drops past MAX_HEADERS (the parser already
    // bounds at MAX_HEADERS, and the engine's 431 header-size check fires first).
    void add_header(std::string_view name, std::string_view value) noexcept {
        if (header_count < MAX_HEADERS) {
            headers[header_count].name = name;
            headers[header_count].value = value;
            ++header_count;
        }
    }

    // --- HTTP/2-only owned backing store ---
    // H1 never touches this (views point into the connection read buffer). H2
    // copies its decoded header/method/path/body bytes here and points the views
    // into this stable, request-lifetime storage. Reserved once, never during
    // the hot H1 path.
    // NOTE: std::deque guarantees stable element addresses across push_back, so
    // string_views returned by earlier own() calls stay valid as more are added
    // (std::vector would reallocate and dangle them). H2-only; never on H1.
    void own_clear() { owned_storage_.clear(); }
    std::string_view own(std::string_view s) {
        owned_storage_.emplace_back(s);
        return std::string_view(owned_storage_.back());
    }

private:
    static bool iequals_ci(std::string_view a, std::string_view b) noexcept {
        if (a.size() != b.size()) return false;
        for (size_t i = 0; i < a.size(); ++i) {
            char ca = a[i], cb = b[i];
            if (ca >= 'A' && ca <= 'Z') ca = static_cast<char>(ca - 'A' + 'a');
            if (cb >= 'A' && cb <= 'Z') cb = static_cast<char>(cb - 'A' + 'a');
            if (ca != cb) return false;
        }
        return true;
    }

    std::deque<std::string> owned_storage_;  // empty on the H1 zero-copy path
};

// CoroResponseHeaders: owned, flat, bounded response-header store that replaces
// the per-response std::unordered_map. Defined in its own header so the HTTP/2
// path can consume it without an include cycle. See response_headers.h.
struct CoroHttpResponse {
    uint16_t status = 200;
    std::string status_message = "OK";
    CoroResponseHeaders headers;
    std::string body;

    // --- Incremental streaming (STATION-96) ---------------------------------
    // When `stream_producer` is set (via bolt::api::Response::stream), the server
    // sends this response with Transfer-Encoding: chunked and NO Content-Length,
    // then DRIVES the producer: every `sink(bytes)` call the producer makes is
    // flushed to the socket as its own chunk frame ({hexlen}\r\n{bytes}\r\n), and
    // when the producer returns the server writes the terminating 0-length chunk.
    // This makes token-by-token output hit the wire as it is produced instead of
    // being buffered until the handler returns.
    //
    // The producer is a SYNCHRONOUS callable run inside the connection coroutine
    // (on the I/O thread, exactly where a buffered handler's body already runs),
    // so it may block while it generates — the same blocking contract the classic
    // buffered path already has. `sink` performs a fully-draining socket write; it
    // is valid ONLY for the duration of the producer call (do not capture it).
    //
    // Empty `stream_producer` (the default) => the classic fully-buffered response
    // path, byte-identical to before. `body` is IGNORED when a producer is set.
    using StreamSink     = std::function<void(std::string_view)>;
    using StreamProducer = std::function<void(const StreamSink&)>;
    StreamProducer stream_producer;  // empty on the buffered path

    // --- Fixed-length (identity) body paths ---------------------------------
    // Chunked streaming (above) cannot carry Content-Length, so it can serve
    // neither a Range reply (206 REQUIRES Content-Length + Content-Range) nor a
    // HEAD reply (Content-Length, no body). These three ADDITIVE fields are the
    // identity-framed alternatives. All default to "off", so a response that
    // touches none of them takes the pre-existing paths byte-for-byte.
    //
    //  * borrowed_data / borrowed_size — the body IS these caller-owned bytes.
    //    They go straight from the caller's memory to the socket: ZERO copies
    //    (the buffered path costs two — one into `body`, one into the header
    //    buffer). `body` is ignored while borrowed_data != nullptr. The caller
    //    owns the lifetime; see Response::send_borrowed for the exact rule.
    //  * body_separate_write — write `body` with its own socket write instead
    //    of appending it to the header buffer, saving one full-body copy.
    //    Implied for borrowed bodies. Purely a write-shape choice: the bytes on
    //    the wire are identical either way.
    //  * fixed_stream_length >= 0 — drive `stream_producer` under
    //    "Content-Length: N, no chunk framing". The producer MUST emit exactly
    //    N bytes; the server never writes past N and closes the connection
    //    rather than leave a short body under a declared length.
    static constexpr int64_t kNoFixedLength = -1;

    const char* borrowed_data       = nullptr;
    size_t      borrowed_size       = 0;
    bool        body_separate_write = false;
    int64_t     fixed_stream_length = kNoFixedLength;

    // The bytes that ARE this response's body — borrowed if the caller supplied
    // borrowed bytes, else the owned `body`. Total and allocation-free; every
    // body writer (H1/H2/H3) must go through it so a borrowed body can never be
    // silently served as empty.
    std::string_view body_bytes() const noexcept {
        if (borrowed_data != nullptr) return std::string_view(borrowed_data, borrowed_size);
        return std::string_view(body);
    }

    // True when this response wants identity fixed-length producer streaming.
    bool is_fixed_stream() const noexcept {
        return fixed_stream_length >= 0 && stream_producer != nullptr;
    }
};

// Handler returns the dispatch_task — its coroutine frame is arena-backed
// (FrameArenaPool) instead of `::operator new`. Drop-in awaitable: the
// `co_await handler_(creq)` sites in coro_unified_server.cpp work unchanged.
using CoroHttpHandler = std::function<http::dispatch_task<CoroHttpResponse>(const CoroHttpRequest&)>;

/**
 * WebSocket Handler Callback
 *
 * Pure C++ WebSocket handler - runs entirely in C++.
 * The handler is invoked when a WebSocket connection is established.
 * Set up message callbacks on the connection inside the handler.
 */
using WebSocketHandler = std::function<void(WebSocketConnection&)>;

/**
 * SSE (Server-Sent Events) Handler Callback for coroutine server
 *
 * The handler receives the I/O dispatcher, file descriptor, and request.
 * It should stream events by writing directly to the fd via io.async_write().
 * The connection stays open until the handler completes or client disconnects.
 *
 * Example:
 *   [](net::IODispatcher& io, int fd, const CoroHttpRequest& req) -> core::coro_task<void> {
 *       SSEWriter sse(io, fd);
 *       for (int i = 0; i < 10; i++) {
 *           co_await sse.send_event("message", "event " + std::to_string(i));
 *       }
 *   }
 */
using CoroSSEHandler = std::function<core::coro_task<void>(
    net::IODispatcher& io, int fd, const CoroHttpRequest& req)>;

/** 0, or the HTTP status a WebSocket / SSE request is refused with. */
using StreamGuard = std::function<int(const CoroHttpRequest&)>;

/**
 * SSE Writer helper for coroutine handlers
 *
 * Provides convenient methods for sending SSE events.
 */
class SSEWriter {
public:
    // A writer for the SSE connection on `fd`; over TLS it writes through the
    // connection's TLS socket (the server registers it for the handler's life).
    SSEWriter(net::IODispatcher& io, int fd) : io_(io), fd_(fd), tls_(sse_tls_for_fd(fd)) {}

    /**
     * Send an event. False if the event type or id holds a line break or NUL
     * (it would split into forged fields), or the client went away.
     */
    core::coro_task<bool> send_event(
        const std::string& event_type,
        const std::string& data,
        const std::string& id = ""
    ) {
        std::string message;
        if (!sse_format_event(message, event_type, data, id)) co_return false;
        co_return co_await write_all(message);
    }

    /** Send a data-only event. */
    core::coro_task<bool> send_data(const std::string& data) {
        std::string message;
        sse_format_event(message, {}, data);
        co_return co_await write_all(message);
    }

    /** Send a comment (keep-alive). */
    core::coro_task<bool> send_comment(const std::string& comment = "") {
        std::string message;
        sse_format_comment(message, comment);
        co_return co_await write_all(message);
    }

    /** Send a retry interval hint to the client. */
    core::coro_task<bool> send_retry(int retry_ms) {
        std::string message;
        if (!sse_format_retry(message, retry_ms)) co_return false;
        co_return co_await write_all(message);
    }

    // Server side: the TLS socket for an SSE connection's fd (nullptr = cleartext).
    static void register_tls(int fd, net::CoroTlsSocket* tls) noexcept;
    static void unregister_tls(int fd) noexcept;

private:
    static net::CoroTlsSocket* sse_tls_for_fd(int fd) noexcept;

    // One write(2) may take only part of an event (G2ETL-70): loop until the
    // whole event is out or the peer is gone.
    core::coro_task<bool> write_all(const std::string& m) {
        std::size_t off = 0;
        for (std::size_t guard = 0; off < m.size() && guard <= m.size(); ++guard) {
            const ssize_t n = tls_ != nullptr
                ? co_await tls_->write(m.data() + off, m.size() - off)
                : co_await io_.async_write(fd_, m.data() + off, m.size() - off);
            if (n <= 0) co_return false;
            off += static_cast<std::size_t>(n);
        }
        co_return off == m.size();
    }

    net::IODispatcher& io_;
    int fd_;
    net::CoroTlsSocket* tls_;
};

/**
 * Coroutine Unified Server Configuration
 */
struct CoroUnifiedServerConfig {
    // TLS configuration
    bool enable_tls = true;
    uint16_t tls_port = 443;
    std::string host = "0.0.0.0";
    // Bind the cleartext HTTP/1.1 listener here instead of `host`, so TLS can
    // face the network while cleartext stays on loopback. Empty = `host`.
    std::string http1_host;

    // Certificate configuration
    std::string cert_file;
    std::string key_file;
    std::string cert_data;  // In-memory certificate (PEM)
    std::string key_data;   // In-memory private key (PEM)

    // ALPN protocols
    std::vector<std::string> alpn_protocols = {"h2", "http/1.1"};

    // Cleartext HTTP/1.1
    bool enable_http1_cleartext = true;
    uint16_t http1_port = 8080;

    // Worker configuration (Seastar-inspired)
    size_t num_io_threads = 1;     // 1-2 recommended
    size_t num_workers = 0;        // 0 = auto (CPU count)

    // Stack size for EVERY thread this server creates (I/O threads, main
    // workers, blocking workers). All of them can end up resuming a
    // request-handling coroutine and running arbitrary handler code up to
    // its next co_await — with the default inline_resume=true on
    // IODispatcherConfig, the I/O threads do this on essentially every
    // request. std::thread offers no portable stack-size control, so a
    // bare std::thread here would silently inherit the platform pthread
    // default (512 KiB on macOS) — comfortably enough for a shallow
    // handler, but not for a deeply recursive one (e.g. chukonu's
    // canonical-plan builders over a multi-way JOIN), where it is a
    // whole-process crash, not a per-request failure. 8 MiB matches a
    // typical Linux pthread default and gives real headroom.
    // G2ICE-111/G2ICE-112.
    size_t stack_size_bytes = core::kDefaultStackBytes;

    // Max concurrently-active streaming responses (Response::stream) on the
    // cleartext HTTP/1.1 path. Each open stream runs its SYNCHRONOUS producer on
    // one worker-pool BLOCKING thread for the stream's lifetime (off the I/O
    // thread — see coro_unified_server.cpp's offloaded streaming), so this sizes
    // the blocking-worker pool. Bounds concurrent streams as deliberate
    // backpressure; extra idle blocking threads park cheaply. The default 2
    // (WorkerPoolConfig) would wedge a 3rd concurrent stream, so we lift it here.
    size_t num_streaming_workers = 8;

    // Backlog
    int backlog = 1024;

    // >= 0: the one enabled listener accepts on this socket, already bound and listening; host and port are not used.
    // The server owns it from start_background() on.
    int listen_fd = -1;

    // Request timeout configuration
    uint32_t request_timeout_ms = 30000;  // Max time for request to be received (30s)
    uint32_t idle_timeout_ms = 60000;     // Max time between requests on keep-alive (60s)

    // Body size limits
    size_t max_body_size = 10 * 1024 * 1024;  // Max request body size (10MB default)
    size_t max_header_size = 8192;            // Max header size (8KB default)

    // HTTP/2 with prior knowledge on the cleartext port (RFC 9113 3.3): a
    // connection opening with the h2 preface is served as HTTP/2.
    bool enable_h2c = true;

    // Graceful shutdown configuration
    // Connection drain deadline (30s). Fixed-response producer ownership may
    // extend shutdown beyond this deadline until finite producers return.
    uint32_t shutdown_timeout_ms = 30000;
    bool enable_signal_handlers = true;     // Install SIGTERM/SIGINT handlers

    // Pure C++ mode - always true for CoroUnifiedServer
    bool pure_cpp_mode = true;

    // Startup limit for each fixed response materialized by TLS H1 or H2.
    // Must be nonzero and <= kMaxFixedResponseBytes (and fit size_t). Declarations
    // above it refuse before reserve/producer invocation; a length mismatch or
    // refusal sends a fresh empty 500 before response headers. HEAD/204/304 never
    // invoke a producer. Cleartext incremental fixed H1 is unaffected. This is
    // a per-response byte limit, not a producer time/cancellation guarantee.
    // New field changes C++ config layout: rebuild all consumers. Callers with
    // larger TLS/H2 fixed responses must explicitly raise this finite limit.
    size_t max_fixed_materialization_bytes = kDefaultFixedMaterializationBytes;
};

/**
 * Coroutine-based Unified HTTP Server
 *
 * High-performance HTTP server using the Seastar-inspired coroutine-on-threadpool
 * architecture.
 *
 * Usage:
 *   CoroUnifiedServerConfig config;
 *   config.tls_port = 8443;
 *   config.http1_port = 8080;
 *
 *   CoroUnifiedServer server(config);
 *   server.set_handler([](const CoroHttpRequest& req) -> http::dispatch_task<CoroHttpResponse> {
 *       CoroHttpResponse response;
 *       response.status = 200;
 *       response.body = "Hello, World!";
 *       response.headers["Content-Type"] = "text/plain";
 *       co_return response;
 *   });
 *
 *   server.start();  // Blocks
 */
class H1FixedStreamPool;

struct H2StreamOut;

/**
 * The response side of one HTTP/2 stream whose handler runs on a blocking
 * worker thread (gRPC server streaming). Frames go to the connection's
 * single writer coroutine, which owns the socket; the reader keeps reading
 * meanwhile (WINDOW_UPDATE, RST_STREAM, other streams' requests). data()
 * blocks while the stream has more than its queue budget unsent. Every call
 * returns false once the stream or connection is gone; the handler should
 * stop then. A handler that returns without trailers() resets the stream.
 */
class H2StreamWriter {
public:
    explicit H2StreamWriter(H2StreamOut* out) noexcept : out_(out) {}
    bool head(uint16_t status, const CoroResponseHeaders& headers);
    bool data(std::string_view bytes);
    bool trailers(const CoroResponseHeaders& trailers);
    bool cancelled() const noexcept;
private:
    H2StreamOut* out_;
};

// Picks the requests a streaming handler serves (others go to the ordinary
// handler); called on the connection's reader.
using H2StreamRoute = std::function<bool(const CoroHttpRequest&)>;
using H2StreamHandler = std::function<void(const CoroHttpRequest&, H2StreamWriter&)>;

class CoroUnifiedServer {
public:
    explicit CoroUnifiedServer(const CoroUnifiedServerConfig& config);
    ~CoroUnifiedServer();

    // Non-copyable, non-movable
    CoroUnifiedServer(const CoroUnifiedServer&) = delete;
    CoroUnifiedServer& operator=(const CoroUnifiedServer&) = delete;

    /**
     * Set the HTTP request handler
     */
    void set_handler(CoroHttpHandler handler);

    /**
     * Cleartext HTTP/2 requests `route` accepts run `handler` on a blocking
     * worker with an H2StreamWriter (see there). Set before start(). TLS
     * connections and per-core reactors whose owner thread is unknown keep
     * the ordinary (buffered) path.
     */
    void set_h2_stream_handler(H2StreamRoute route, H2StreamHandler handler);

    /**
     * Register a pure C++ WebSocket handler
     *
     * @param path WebSocket path (e.g., "/ws/echo")
     * @param handler Callback invoked when WebSocket connection established
     */
    void add_websocket_handler(const std::string& path, WebSocketHandler handler);

    /**
     * Get WebSocket handler for a path
     *
     * @param path WebSocket path
     * @return Pointer to handler, or nullptr if not found
     */
    static WebSocketHandler* get_websocket_handler(const std::string& path);

    /**
     * Register a pure C++ SSE (Server-Sent Events) handler
     *
     * The handler receives I/O dispatcher and fd for async event streaming.
     * SSE headers are automatically sent before the handler is called.
     *
     * @param path SSE endpoint path (e.g., "/events")
     * @param handler Coroutine that streams events to the client
     */
    void add_sse_handler(const std::string& path, CoroSSEHandler handler);

    /**
     * Get SSE handler for a path
     *
     * @param path SSE endpoint path
     * @return Pointer to handler, or nullptr if not found
     */
    static CoroSSEHandler* get_sse_handler(const std::string& path);

    /**
     * WebSocket upgrades and SSE streams never pass the middleware chain. The
     * guard sees each one before any byte is answered: 0 lets it through, any
     * other value is the HTTP status it is refused with. Set before start().
     */
    void set_stream_guard(StreamGuard guard) { stream_guard_ = std::move(guard); }

    /**
     * Start the server (blocking)
     */
    int start();

    /**
     * Start the server in background (non-blocking)
     */
    int start_background();

    /**
     * Stop the server.
     * Cancels fixed responses and retains I/O until their finite producers and
     * request contexts release ownership; may exceed shutdown_timeout_ms.
     */
    void stop();

    /**
     * Initiate graceful shutdown
     *
     * Stops accepting new connections and waits for in-flight requests to complete.
     * If connections remain after shutdown_timeout_ms, cancels fixed responses.
     * Their finite producers and request contexts must release ownership before
     * I/O stops, so this call may exceed the deadline.
     *
     * @return true if the initial connection drain met the deadline, false otherwise
     */
    bool shutdown_gracefully();

    /**
     * Set ultra-fast callback for maximum performance HTTP/1.1 handling.
     * 
     * This callback writes directly to a pre-allocated buffer with zero allocations.
     * Best for benchmarks and high-throughput scenarios. Bypasses normal routing.
     *
     * @param callback Raw function pointer for zero-overhead dispatch
     */
    void set_ultra_fast_callback(Http1Connection::UltraFastCallback callback);

    /**
     * Get ultra-fast callback
     *
     * @return Pointer to callback, or nullptr if not set
     */
    static Http1Connection::UltraFastCallback get_ultra_fast_callback() noexcept;

    /**
     * Check if server is running (not stopped or draining)
     */
    bool is_running() const noexcept {
        CoroShutdownState state = shutdown_state_.load(std::memory_order_acquire);
        return state == CoroShutdownState::RUNNING;
    }

    /**
     * Check if server is accepting new connections
     * Returns false during DRAINING or STOPPED states
     */
    bool is_accepting() const noexcept {
        CoroShutdownState state = shutdown_state_.load(std::memory_order_acquire);
        return state == CoroShutdownState::RUNNING;
    }

    /**
     * Check if server is in shutdown/draining state
     */
    bool is_draining() const noexcept {
        CoroShutdownState state = shutdown_state_.load(std::memory_order_acquire);
        return state == CoroShutdownState::DRAINING;
    }

    /**
     * Get current shutdown state
     */
    CoroShutdownState get_shutdown_state() const noexcept {
        return shutdown_state_.load(std::memory_order_acquire);
    }

    /**
     * Get number of active connections
     */
    uint64_t get_active_connections() const noexcept {
        return drain_.active();
    }

    // Graceful-shutdown drain gate; exposed for the shutdown wake tests.
    DrainGate& drain_gate() noexcept { return drain_; }

    /**
     * Get the server's unified async I/O dispatcher (the event loop that backs
     * all TCP/HTTP connections). Valid only AFTER start()/start_background()
     * has created it; returns nullptr before then. Used to run additional
     * protocols (e.g. WebRTC UDP) on the SAME unified loop instead of a private
     * thread.
     */
    net::IODispatcher* io_dispatcher() noexcept { return io_dispatcher_.get(); }

    /**
     * Track connection open - returns false if draining (reject connection)
     */
    bool track_connection_open() noexcept {
        if (!is_accepting()) return false;
        drain_.open_one();
        return true;
    }

    /**
     * Track connection close - decrements counter and notifies shutdown if last connection
     */
    void track_connection_close() noexcept {
        if (drain_.close_one() && is_draining()) {
            drain_.wake();
        }
    }

    /**
     * Get last error message
     */
    const std::string& get_error() const noexcept {
        return error_message_;
    }

    /**
     * Get global server instance (for signal handlers)
     */
    static CoroUnifiedServer* get_instance() noexcept {
        return s_instance_;
    }

    /**
     * Get request timeout in milliseconds
     */
    uint32_t get_request_timeout_ms() const noexcept {
        return config_.request_timeout_ms;
    }

    /**
     * Get idle timeout in milliseconds
     */
    uint32_t get_idle_timeout_ms() const noexcept {
        return config_.idle_timeout_ms;
    }

    /**
     * Get max body size in bytes
     */
    size_t get_max_body_size() const noexcept {
        return config_.max_body_size;
    }

    /**
     * Get max header size in bytes
     */
    size_t get_max_header_size() const noexcept {
        return config_.max_header_size;
    }

    /**
     * Get statistics
     */
    struct Stats {
        uint64_t connections_accepted;
        uint64_t connections_active;
        uint64_t requests_total;
        uint64_t requests_http1;
        uint64_t requests_http2;
    };

    Stats get_stats() const noexcept;

private:
    // TLS connection handler coroutine
    core::coro_task<void> handle_tls_connection(net::IODispatcher& io, int fd);

    // Cleartext HTTP/1.1 handler coroutine
    core::coro_task<void> handle_cleartext_connection(net::IODispatcher& io, int fd);

    // HTTP/1.1 request handling loop
    core::coro_task<void> handle_http1_connection(net::IODispatcher& io, int fd, net::CoroTlsSocket* tls);

    // HTTP/2 request handling loop
    // `initial` holds bytes already read from the socket (the h2c preface).
    core::coro_task<void> handle_http2_connection(net::IODispatcher& io, int fd, net::CoroTlsSocket* tls,
                                                  const uint8_t* initial = nullptr,
                                                  size_t initial_len = 0);

    // WebSocket connection handler coroutine
    core::coro_task<void> handle_websocket_connection(
        net::IODispatcher& io, int fd, WebSocketConnection& ws_conn,
        net::CoroTlsSocket* tls);

    // HTTP/2 with streamed responses: a reader (this coroutine), one writer
    // coroutine owning the socket's writes, and handlers on blocking workers.
    core::coro_task<void> handle_http2_stream_connection(net::IODispatcher& io, int fd, net::CoroTlsSocket* tls,
                                                         const uint8_t* initial, size_t initial_len,
                                                         size_t io_thread_index);

    void cancel_fixed_streams();

    // Signal handler installation
    void install_signal_handlers();
    static void signal_handler(int signum);

    // Pure C++ WebSocket handlers (path → handler mapping)
    StreamGuard stream_guard_;
    static std::unordered_map<std::string, WebSocketHandler> s_websocket_handlers_;

    // Pure C++ SSE handlers (path → handler mapping)
    static std::unordered_map<std::string, CoroSSEHandler> s_sse_handlers_;

    // Ultra-fast callback for bypassing routing (maximum performance)
    static Http1Connection::UltraFastCallback s_ultra_fast_callback_;

    // Global instance for signal handlers
    static CoroUnifiedServer* s_instance_;

    CoroUnifiedServerConfig config_;
    CoroHttpHandler handler_;
    H2StreamRoute h2_stream_route_;
    H2StreamHandler h2_stream_handler_;

    // TLS context
    std::shared_ptr<net::TlsContext> tls_context_;

    // Startup fixed-stream slots outlive workers and I/O engines (reverse member
    // destruction order); final-drain writes always reference live slot bytes.
    std::unique_ptr<H1FixedStreamPool> fixed_stream_pool_;

    // Workers and I/O infrastructure
    ParkedReads parked_reads_;   // ended when a drain begins; outlives the connections' frames
    std::unique_ptr<core::WorkerThreadPool> worker_pool_;
    std::unique_ptr<net::IODispatcher> io_dispatcher_;

    // Listeners
    std::unique_ptr<net::CoroTcpListener> tls_listener_;
    std::unique_ptr<net::CoroTcpListener> cleartext_listener_;

    std::string error_message_;

    // Graceful shutdown support
    std::atomic<CoroShutdownState> shutdown_state_{CoroShutdownState::STOPPED};
    std::atomic<bool> stop_requested_{false};
    DrainGate drain_;

    // Statistics (cache-line aligned to prevent false sharing)
    alignas(core::kCacheLineSize) std::atomic<uint64_t> connections_accepted_{0};
    alignas(core::kCacheLineSize) std::atomic<uint64_t> requests_total_{0};
    alignas(core::kCacheLineSize) std::atomic<uint64_t> requests_http1_{0};
    alignas(core::kCacheLineSize) std::atomic<uint64_t> requests_http2_{0};
};

} // namespace http
} // namespace bolt::api
