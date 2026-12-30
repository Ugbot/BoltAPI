// G2CHK-1563: a graceful stop ends connections that wait for their client and lets a running request finish.

#include <gtest/gtest.h>

#include "boltapi/http/http2_connection.h"
#include "boltapi/net/sys_compat.h"
#include "boltapi/server/coro_unified_server.h"

#include <atomic>
#include <chrono>
#include <csignal>
#include <cstring>
#include <string>
#include <thread>
#include <vector>

namespace {

using bolt::api::http::CoroHttpRequest;
using bolt::api::http::CoroHttpResponse;
using bolt::api::http::CoroUnifiedServer;
using bolt::api::http::CoroUnifiedServerConfig;
namespace sys = bolt::api::net::sys;
using Clock = std::chrono::steady_clock;
using namespace std::chrono_literals;

constexpr std::uint16_t kPort = 19343;
constexpr auto kPrompt = 2000ms;
constexpr std::uint32_t kDeadlineMs = 8000;

std::atomic<bool> g_in_handler{false};

CoroUnifiedServerConfig config_of() {
    CoroUnifiedServerConfig c;
    c.enable_tls = false;
    c.enable_http1_cleartext = true;
    c.enable_h2c = true;
    c.http1_port = kPort;
    c.host = "127.0.0.1";
    c.num_io_threads = 2;
    c.num_workers = 2;
    c.enable_signal_handlers = false;
    c.shutdown_timeout_ms = kDeadlineMs;
    return c;
}

void install(CoroUnifiedServer& server) {
    server.set_handler([](const CoroHttpRequest& req) -> bolt::api::http::dispatch_task<CoroHttpResponse> {
        if (req.path == "/slow") {
            g_in_handler.store(true);
            std::this_thread::sleep_for(400ms);
        }
        CoroHttpResponse r;
        r.status = 200;
        r.body = "done";
        co_return r;
    });
}

int dial() {
    sys::startup();
#ifndef _WIN32
    std::signal(SIGPIPE, SIG_IGN);
#endif
    const auto fd = ::socket(AF_INET, SOCK_STREAM, 0);
    sockaddr_in a{};
    a.sin_family = AF_INET;
    a.sin_port = htons(kPort);
    a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    if (::connect(fd, reinterpret_cast<const sockaddr*>(&a), sizeof(a)) != 0) return -1;
    return static_cast<int>(fd);
}

void send_text(int fd, const std::string& s) {
    ASSERT_EQ(sys::send_bytes(fd, s.data(), s.size()), static_cast<ssize_t>(s.size()));
}

std::string read_until(int fd, const char* end) {
    std::string got;
    char buf[4096];
    while (end == nullptr || got.find(end) == std::string::npos) {
        const ssize_t n = sys::recv_bytes(fd, buf, sizeof(buf));
        if (n <= 0) break;
        got.append(buf, static_cast<std::size_t>(n));
    }
    return got;
}

const std::string kGet = "GET /x HTTP/1.1\r\nHost: t\r\n\r\n";
const std::string kSlow = "GET /slow HTTP/1.1\r\nHost: t\r\n\r\n";

TEST(GracefulIdle, IdleClientsDoNotHoldTheDrain) {
    CoroUnifiedServer server(config_of());
    install(server);
    ASSERT_EQ(server.start_background(), 0);

    const int kept = dial(), silent = dial(), h2 = dial();
    ASSERT_GE(kept, 0);
    ASSERT_GE(silent, 0);
    ASSERT_GE(h2, 0);
    send_text(kept, kGet);
    EXPECT_NE(read_until(kept, "done").find("200"), std::string::npos);
    std::string preface(reinterpret_cast<const char*>(bolt::api::http2::CONNECTION_PREFACE),
                        bolt::api::http2::CONNECTION_PREFACE_LEN);
    preface.append("\0\0\0\4\0\0\0\0\0", 9);
    send_text(h2, preface);
    char byte = 0;
    ASSERT_EQ(sys::recv_bytes(h2, &byte, 1), 1);
    std::this_thread::sleep_for(100ms);
    EXPECT_EQ(server.get_active_connections(), 3u);

    const auto t0 = Clock::now();
    EXPECT_TRUE(server.shutdown_gracefully());
    EXPECT_LT(Clock::now() - t0, kPrompt) << "an idle client held the drain";
    EXPECT_TRUE(read_until(kept, nullptr).empty());
    const std::string bye = read_until(h2, nullptr);
    ASSERT_GE(bye.size(), 17u);
    EXPECT_EQ(bye[bye.size() - 17 + 3], '\x07') << "HTTP/2 clients are told with GOAWAY";
    for (const int fd : {kept, silent, h2}) sys::close_socket(fd);
}

TEST(GracefulIdle, AWebSocketIsToldTheServerIsGoing) {
    CoroUnifiedServer server(config_of());
    install(server);
    std::atomic<int> closed{0};
    server.add_websocket_handler("/ws", [&closed](bolt::api::http::WebSocketConnection& ws) {
        ws.on_close = [&closed](std::uint16_t code, const char*) { closed.store(code); };
    });
    ASSERT_EQ(server.start_background(), 0);
    const int fd = dial();
    ASSERT_GE(fd, 0);
    send_text(fd, "GET /ws HTTP/1.1\r\nHost: t\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
                  "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n");
    ASSERT_NE(read_until(fd, "\r\n\r\n").find("101"), std::string::npos);
    std::this_thread::sleep_for(100ms);

    const auto t0 = Clock::now();
    EXPECT_TRUE(server.shutdown_gracefully());
    EXPECT_LT(Clock::now() - t0, kPrompt) << "an idle WebSocket held the drain";
    const std::string bye = read_until(fd, nullptr);
    ASSERT_GE(bye.size(), 4u);
    EXPECT_EQ(static_cast<unsigned char>(bye[0]), 0x88u);
    EXPECT_EQ((static_cast<unsigned char>(bye[2]) << 8) | static_cast<unsigned char>(bye[3]), 1001);
    EXPECT_EQ(closed.load(), 1001);
    sys::close_socket(fd);
}

TEST(GracefulIdle, ARunningRequestStillAnswers) {
    CoroUnifiedServer server(config_of());
    install(server);
    ASSERT_EQ(server.start_background(), 0);
    g_in_handler.store(false);
    const int fd = dial();
    ASSERT_GE(fd, 0);
    send_text(fd, kSlow);
    while (!g_in_handler.load()) std::this_thread::sleep_for(1ms);

    const auto t0 = Clock::now();
    EXPECT_TRUE(server.shutdown_gracefully());
    EXPECT_LT(Clock::now() - t0, kPrompt);
    const std::string got = read_until(fd, nullptr);
    EXPECT_NE(got.find("200"), std::string::npos);
    EXPECT_NE(got.find("done"), std::string::npos);
    sys::close_socket(fd);
}

// Clients between requests at every point of the loop when the drain begins: none may be missed.
TEST(GracefulIdle, NoReadIsMissedWhileClientsAreBusy) {
    for (int round = 0; round < 30; ++round) {
        CoroUnifiedServer server(config_of());
        install(server);
        ASSERT_EQ(server.start_background(), 0);
        std::vector<std::thread> clients;
        std::atomic<int> answered{0};
        for (int c = 0; c < 8; ++c) {
            clients.emplace_back([&answered] {
                const int fd = dial();
                if (fd < 0) return;
                for (;;) {
                    if (sys::send_bytes(fd, kGet.data(), kGet.size()) <= 0) break;
                    if (read_until(fd, "done").find("done") == std::string::npos) break;
                    answered.fetch_add(1);
                }
                sys::close_socket(fd);
            });
        }
        while (answered.load() < 50 + round * 7) std::this_thread::yield();
        const auto t0 = Clock::now();
        EXPECT_TRUE(server.shutdown_gracefully());
        EXPECT_LT(Clock::now() - t0, kPrompt) << "round " << round;
        for (auto& t : clients) t.join();
    }
}

}  // namespace
