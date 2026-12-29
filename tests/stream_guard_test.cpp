// stream_guard_test.cpp — WebSocket and SSE requests never pass the middleware
// chain; App::stream_guard decides each one before a byte is answered. Also the
// matched pattern on Request and the list of registered routes.

#include "boltapi/app.h"
#include "boltapi/net/sys_compat.h"

#include <gtest/gtest.h>

#include <atomic>
#include <chrono>
#include <cstring>
#include <random>
#include <string>
#include <thread>

namespace api  = bolt::api;
namespace core = bolt::api::core;
namespace net  = bolt::api::net;
namespace http = bolt::api::http;
namespace sys  = bolt::api::net::sys;

namespace {

constexpr uint16_t kPort = 19283;
std::atomic<int> g_streams{0};

int connect_client() {
    const int fd = static_cast<int>(::socket(AF_INET, SOCK_STREAM, 0));
    if (fd < 0) return -1;
    sockaddr_in addr;
    std::memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_port = htons(kPort);
    ::inet_pton(AF_INET, "127.0.0.1", &addr.sin_addr);
    if (::connect(fd, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) < 0) { sys::close_socket(fd); return -1; }
#ifdef _WIN32
    const DWORD tv = 3000;
    ::setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, reinterpret_cast<const char*>(&tv), sizeof(tv));
#else
    timeval tv{3, 0};
    ::setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, reinterpret_cast<const char*>(&tv), sizeof(tv));
#endif
    return fd;
}

// The answer's head, or "" when the server closed without one.
std::string ask(const std::string& request) {
    const int fd = connect_client();
    if (fd < 0) return {};
    std::string got;
    if (sys::send_bytes(fd, request.data(), request.size()) == static_cast<ssize_t>(request.size())) {
        for (int i = 0; i < 64 && got.find("\r\n\r\n") == std::string::npos; ++i) {
            char buf[2048];
            const ssize_t n = sys::recv_bytes(fd, buf, sizeof(buf));
            if (n <= 0) break;
            got.append(buf, static_cast<std::size_t>(n));
        }
    }
    sys::close_socket(fd);
    return got;
}

std::string sse(const std::string& headers) {
    return ask("GET /events?after=1 HTTP/1.1\r\nHost: x\r\nAccept: text/event-stream\r\n" + headers + "\r\n");
}

std::string ws(const std::string& headers) {
    return ask("GET /ws HTTP/1.1\r\nHost: x\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
               "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n" + headers + "\r\n");
}

bool status(const std::string& reply, const char* code) { return reply.rfind(std::string("HTTP/1.1 ") + code, 0) == 0; }

class StreamGuard : public ::testing::Test {
protected:
    static void SetUpTestSuite() {
        sys::startup();
        app_ = new api::App();
        app_->use([](api::Request& req, api::Response& res, std::function<void()> next) {
            res.header("x-route", std::string(req.route()));
            next();
        });
        app_->get("/items/{id}", [](api::Request&, api::Response& res) { res.ok().text("item"); });
        app_->post("/items", [](api::Request&, api::Response& res) { res.ok().text("made"); });
        app_->websocket("/ws", [](http::WebSocketConnection&) { g_streams.fetch_add(1); });
        app_->sse_coro("/events", [](net::IODispatcher& io, int fd, const http::CoroHttpRequest&) -> core::coro_task<void> {
            g_streams.fetch_add(1);
            http::SSEWriter out(io, fd);
            (void)co_await out.send_event("tick", "1");
        });
        app_->stream_guard([](const http::CoroHttpRequest& req) {
            const std::string_view who = req.find_header("Authorization");
            return who.empty() ? 401 : who == "Bearer good" ? 0 : 403;
        });
        ASSERT_EQ(app_->start_background("127.0.0.1", kPort), 0);
        std::this_thread::sleep_for(std::chrono::milliseconds(350));
    }
    static void TearDownTestSuite() { if (app_ != nullptr) { app_->stop(); delete app_; app_ = nullptr; } }
    void SetUp() override { g_streams.store(0); }
    static api::App* app_;
};
api::App* StreamGuard::app_ = nullptr;

TEST_F(StreamGuard, RefusesBeforeTheHandlerRuns) {
    const std::string anon_sse = sse(""), anon_ws = ws("");
    EXPECT_TRUE(status(anon_sse, "401")) << anon_sse;
    EXPECT_NE(anon_sse.find("WWW-Authenticate: Bearer"), std::string::npos);
    EXPECT_TRUE(status(anon_ws, "401")) << anon_ws;
    EXPECT_TRUE(status(sse("Authorization: Bearer other\r\n"), "403"));
    EXPECT_TRUE(status(ws("Authorization: Bearer other\r\n"), "403"));
    EXPECT_EQ(g_streams.load(), 0);
}

TEST_F(StreamGuard, AdmitsAStreamTheGuardAllows) {
    const std::string s = sse("Authorization: Bearer good\r\n"), w = ws("Authorization: Bearer good\r\n");
    EXPECT_TRUE(status(s, "200")) << s;
    EXPECT_NE(s.find("text/event-stream"), std::string::npos);
    EXPECT_TRUE(status(w, "101")) << w;
}

TEST_F(StreamGuard, OnlyTheExactTokenPassesOverRandomOnes) {
    std::mt19937 rng(20261228);
    for (int i = 0; i < 40; ++i) {
        std::string token;
        for (std::uint32_t n = 1 + rng() % 24; n > 0; --n) token += static_cast<char>('a' + rng() % 26);
        const std::string h = "Authorization: Bearer " + token + "\r\n";
        const std::string reply = i % 2 == 0 ? sse(h) : ws(h);
        EXPECT_TRUE(status(reply, token == "good" ? (i % 2 == 0 ? "200" : "101") : "403")) << token << "\n" << reply;
    }
}

TEST_F(StreamGuard, MiddlewareSeesTheMatchedPattern) {
    const std::string r = ask("GET /items/42 HTTP/1.1\r\nHost: x\r\n\r\n");
    ASSERT_TRUE(status(r, "200")) << r;
    EXPECT_NE(r.find("/items/{id}"), std::string::npos) << r;
}

TEST_F(StreamGuard, EveryRegisteredRouteIsListed) {
    std::string all;
    app_->for_each_route([&all](std::string_view method, std::string_view path) {
        all.append(method).append(" ").append(path).append(";");
    });
    EXPECT_EQ(all, "GET /items/{id};POST /items;WS /ws;SSE /events;");
}

}  // namespace
