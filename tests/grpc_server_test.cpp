// proto/grpc_server.h over a real TCP socket, driven by boltapi's own HTTP/2
// client: unary echo, server streaming with trailers, unknown method,
// grpc-status-details-bin, and a nestable call dispatched mid-stream. Every test
// runs on both hosts (a thread per connection, the reactor) over TCP, TLS and a
// Unix socket.
#include "boltapi/proto/grpc_server.h"
#include "boltapi/http/http2_connection.h"
#include "boltapi/net/tls_cert_generator.h"
#include "boltapi/proto/flight_sql_codec.h"

#include <gtest/gtest.h>

#include <arpa/inet.h>
#include <netinet/in.h>
#include <openssl/ssl.h>
#include <poll.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <unistd.h>

#include <atomic>
#include <chrono>
#include <cstring>
#include <map>
#include <memory>
#include <string>
#include <thread>
#include <vector>

namespace {

namespace g = bolt::api::proto::grpc;
namespace cd = bolt::api::proto::flightsql::codec;
using Connection = bolt::api::http2::Http2Connection;
using Kind = Connection::ResponseEventKind;
using bolt::api::http::HPACKHeader;

std::atomic<bool> g_release{false};

class TestService final : public g::IService {
public:
    bool nestable(std::string_view m) noexcept override { return m == "/t.S/Ping"; }
    void handle(const g::Call& call, g::Responder& out) noexcept override {
        std::size_t pos = 0;
        std::string_view msg;
        bool bad = false;
        std::string all;
        while (g::next_message(call.body, &pos, &msg, &bad)) all.append(msg);
        if (call.method == "/t.S/Echo") {
            if (out.send(all)) out.finish(g::Code::kOk, {});
        } else if (call.method == "/t.S/Stream") {
            for (int i = 0; i < 50; ++i) {
                if (!out.send(std::string(4000, static_cast<char>('a' + i % 26)))) return;
            }
            out.finish(g::Code::kOk, {});
        } else if (call.method == "/t.S/Hold") {
            // A long call: runs until another call of the same connection releases it.
            if (!out.send("held")) return;
            for (int i = 0; i < 8000 && !g_release.load() && !out.cancelled(); ++i) {
                out.poll();
                std::this_thread::sleep_for(std::chrono::milliseconds(1));
            }
            out.finish(g_release.load() ? g::Code::kOk : g::Code::kDeadlineExceeded, {});
        } else if (call.method == "/t.S/Release") {
            g_release = true;
            if (out.send("released")) out.finish(g::Code::kOk, {});
        } else if (call.method == "/t.S/Fail") {
            out.finish_with_details(g::Code::kInvalidArgument, "bad thing", "\x08\x03");
        } else if (call.method == "/t.S/Ping") {
            if (out.send("pong")) out.finish(g::Code::kOk, {});
        } else {
            out.finish(g::Code::kUnimplemented, "no such method");
        }
    }
};

class Factory final : public g::IServiceFactory {
public:
    g::IService* create() noexcept override { return new TestService(); }
    void destroy(g::IService* s) noexcept override { delete s; }
};

struct Response {
    std::string data;
    std::map<std::string, std::string> trailers;
    bool complete = false;
};

// One client connection over TCP; requests are unary-framed gRPC messages.
class Client {
public:
    Client(std::uint16_t port, const std::string& unix_path, bool tls) : conn_(false) {
        if (!unix_path.empty()) {
            fd_ = ::socket(AF_UNIX, SOCK_STREAM, 0);
            sockaddr_un u{};
            u.sun_family = AF_UNIX;
            std::memcpy(u.sun_path, unix_path.c_str(), unix_path.size() + 1);
            connected_ = ::connect(fd_, reinterpret_cast<sockaddr*>(&u), sizeof(u)) == 0;
        } else {
            fd_ = ::socket(AF_INET, SOCK_STREAM, 0);
            sockaddr_in a{};
            a.sin_family = AF_INET;
            a.sin_port = htons(port);
            ::inet_pton(AF_INET, "127.0.0.1", &a.sin_addr);
            connected_ = ::connect(fd_, reinterpret_cast<sockaddr*>(&a), sizeof(a)) == 0;
        }
        if (tls && connected_) {
            ctx_ = SSL_CTX_new(TLS_client_method());
            static const unsigned char kH2[] = {2, 'h', '2'};
            SSL_CTX_set_alpn_protos(ctx_, kH2, sizeof(kH2));
            SSL_CTX_set_verify(ctx_, SSL_VERIFY_NONE, nullptr);
            ssl_ = SSL_new(ctx_);
            SSL_set_fd(ssl_, fd_);
            connected_ = SSL_connect(ssl_) == 1;
        }
        conn_.set_response_callback([this](const Connection::ResponseEvent& e) {
            Response& r = responses_[e.stream_id];
            if (e.kind == Kind::Data) r.data.append(e.data);
            if (e.kind == Kind::Trailers || (e.kind == Kind::Headers && e.end_stream)) {
                for (std::size_t i = 0; i < e.header_count; ++i) {
                    r.trailers[std::string(e.headers[i].name)] = std::string(e.headers[i].value);
                }
            }
            if (e.kind == Kind::Complete || e.kind == Kind::Reset) r.complete = true;
        });
    }
    ~Client() {
        if (ssl_ != nullptr) SSL_free(ssl_);
        if (ctx_ != nullptr) SSL_CTX_free(ctx_);
        if (fd_ >= 0) ::close(fd_);
    }
    bool ok() const { return connected_; }

    std::uint32_t call(const std::string& path, const std::string& payload) {
        std::uint8_t prefix[5];
        cd::grpc_frame_prefix(prefix, static_cast<std::uint32_t>(payload.size()));
        bodies_.push_back(std::string(reinterpret_cast<char*>(prefix), 5) + payload);
        paths_.push_back(path);
        const HPACKHeader h[] = {{":method", "POST"}, {":scheme", "http"}, {":path", paths_.back()},
                                 {":authority", "local"}, {"content-type", "application/grpc"},
                                 {"te", "trailers"}};
        auto r = conn_.send_request(h, 6, bodies_.back());
        return r.is_ok() ? r.value() : 0;
    }

    // Pump until stream `id` completes or the deadline passes.
    bool wait(std::uint32_t id, int ms = 5000) {
        const auto end = std::chrono::steady_clock::now() + std::chrono::milliseconds(ms);
        std::uint8_t buf[65536];
        while (std::chrono::steady_clock::now() < end) {
            flush();
            if (responses_[id].complete) return true;
            pollfd p{fd_, POLLIN, 0};
            if ((ssl_ == nullptr || SSL_pending(ssl_) == 0) && ::poll(&p, 1, 20) <= 0) continue;
            const ssize_t n = ssl_ != nullptr ? SSL_read(ssl_, buf, sizeof(buf)) : ::recv(fd_, buf, sizeof(buf), 0);
            if (n <= 0) return false;
            if (conn_.process_input(buf, static_cast<std::size_t>(n)).is_err()) return false;
        }
        return false;
    }
    Response& operator[](std::uint32_t id) { return responses_[id]; }

private:
    void flush() {
        const std::uint8_t* p = nullptr;
        std::size_t n = 0;
        while (conn_.get_output(&p, &n) && n > 0) {
            const ssize_t w = ssl_ != nullptr ? SSL_write(ssl_, p, static_cast<int>(n)) : ::send(fd_, p, n, 0);
            if (w <= 0) return;
            conn_.commit_output(static_cast<std::size_t>(w));
        }
    }

    int fd_ = -1;
    SSL_CTX* ctx_ = nullptr;
    SSL* ssl_ = nullptr;
    bool connected_ = false;
    Connection conn_;
    std::map<std::uint32_t, Response> responses_;
    std::vector<std::string> bodies_;
    std::vector<std::string> paths_;
};

std::string unframe_all(const std::string& data) {
    std::string out;
    std::size_t pos = 0;
    std::string_view m;
    bool bad = false;
    while (g::next_message(data, &pos, &m, &bad)) out.append(m);
    EXPECT_FALSE(bad);
    return out;
}

enum class Link { Tcp, Tls, Unix };
struct Mode {
    bool reactor;
    Link link;
};

// Both hosts: thread per connection, and the boltapi reactor (Config::reactor).
class GrpcServerTest : public ::testing::TestWithParam<Mode> {
protected:
    void SetUp() override {
        g_release = false;
        g::Config cfg;
        cfg.max_connections = 2;
        cfg.reactor = GetParam().reactor;
        if (GetParam().link == Link::Tls) {
            bolt::api::net::CertGeneratorConfig cc;
            cc.common_name = "localhost";
            const auto made = bolt::api::net::TlsCertGenerator::generate(cc);
            ASSERT_TRUE(made.success);
            cfg.tls_cert_pem = made.cert_pem;
            cfg.tls_key_pem = made.key_pem;
        } else if (GetParam().link == Link::Unix) {
            path_ = "/tmp/boltapi-grpc-" + std::to_string(::getpid()) + ".sock";
            cfg.unix_path = path_;
        }
        server_ = std::make_unique<g::Server>(cfg, factory_);
        ASSERT_TRUE(server_->start_background().is_ok());
        if (path_.empty()) ASSERT_NE(server_->local_port(), 0);   // port 0 asked for: the OS chose one
    }
    void TearDown() override {
        server_->stop();
        struct stat st{};
        if (!path_.empty()) EXPECT_NE(::stat(path_.c_str(), &st), 0) << "the socket file is left behind";
    }
    std::unique_ptr<Client> connect() {
        return std::make_unique<Client>(server_->local_port(), path_, GetParam().link == Link::Tls);
    }
    std::string path_;
    Factory factory_;
    std::unique_ptr<g::Server> server_;
};

TEST_P(GrpcServerTest, UnaryEchoAndUnknownMethod) {
    const auto client = connect();
    Client& c = *client;
    ASSERT_TRUE(c.ok());
    const auto a = c.call("/t.S/Echo", "hello");
    ASSERT_TRUE(c.wait(a));
    EXPECT_EQ(unframe_all(c[a].data), "hello");
    EXPECT_EQ(c[a].trailers["grpc-status"], "0");
    const auto b = c.call("/t.S/Nope", "");
    ASSERT_TRUE(c.wait(b));
    EXPECT_EQ(c[b].trailers["grpc-status"], "12");
    EXPECT_EQ(c[b].trailers["grpc-message"], "no such method");
}

TEST_P(GrpcServerTest, ServerStreamPastTheWindowThenTrailers) {
    const auto client = connect();
    Client& c = *client;
    ASSERT_TRUE(c.ok());
    const auto s = c.call("/t.S/Stream", "");
    ASSERT_TRUE(c.wait(s));
    const std::string all = unframe_all(c[s].data);
    ASSERT_EQ(all.size(), 50u * 4000u);
    EXPECT_EQ(all[0], 'a');
    EXPECT_EQ(all[4000], 'b');
    EXPECT_EQ(c[s].trailers["grpc-status"], "0");
}

TEST_P(GrpcServerTest, ErrorDetailsTrailer) {
    const auto client = connect();
    Client& c = *client;
    ASSERT_TRUE(c.ok());
    const auto f = c.call("/t.S/Fail", "");
    ASSERT_TRUE(c.wait(f));
    EXPECT_EQ(c[f].trailers["grpc-status"], "3");
    EXPECT_EQ(c[f].trailers["grpc-status-details-bin"], "CAM");   // base64("\x08\x03"), unpadded
}

TEST_P(GrpcServerTest, NestableCallAnsweredWhileAStreamIsOpen) {
    const auto client = connect();
    Client& c = *client;
    ASSERT_TRUE(c.ok());
    const auto s = c.call("/t.S/Stream", "");
    const auto p = c.call("/t.S/Ping", "");
    ASSERT_TRUE(c.wait(p));
    EXPECT_EQ(unframe_all(c[p].data), "pong");
    ASSERT_TRUE(c.wait(s));
    EXPECT_EQ(unframe_all(c[s].data).size(), 50u * 4000u);
}

// The reactor's reason to exist: a call is answered while another call of the same connection still runs.
TEST_P(GrpcServerTest, AnyCallIsAnsweredWhileALongOneRuns) {
    if (!GetParam().reactor) GTEST_SKIP() << "the thread host answers only nestable calls";
    const auto client = connect();
    Client& c = *client;
    ASSERT_TRUE(c.ok());
    const auto held = c.call("/t.S/Hold", "");
    const auto echo = c.call("/t.S/Echo", "in between");
    ASSERT_TRUE(c.wait(echo));
    EXPECT_EQ(unframe_all(c[echo].data), "in between");
    EXPECT_FALSE(c[held].complete);
    const auto release = c.call("/t.S/Release", "");
    ASSERT_TRUE(c.wait(release));
    ASSERT_TRUE(c.wait(held));
    EXPECT_EQ(c[held].trailers["grpc-status"], "0");
}

// Requests go in while responses come out, on one connection: both directions of a TLS connection are in use at once.
TEST_P(GrpcServerTest, ReadsAndWritesAtTheSameTime) {
    if (!GetParam().reactor) GTEST_SKIP() << "the thread host runs one call at a time";
    const auto client = connect();
    Client& c = *client;
    ASSERT_TRUE(c.ok());
    std::vector<std::uint32_t> streams, echoes;
    std::vector<std::string> sent;
    for (int round = 0; round < 40; ++round) {
        streams.clear(); echoes.clear(); sent.clear();
        for (int k = 0; k < 6; ++k) {
            sent.push_back(std::string(static_cast<std::size_t>(9000 + 1700 * k + round), static_cast<char>('A' + k)));
            streams.push_back(c.call("/t.S/Stream", ""));
            echoes.push_back(c.call("/t.S/Echo", sent.back()));
            ASSERT_NE(streams.back(), 0u); ASSERT_NE(echoes.back(), 0u);
        }
        for (std::size_t k = 0; k < sent.size(); ++k) {
            ASSERT_TRUE(c.wait(echoes[k])) << round << " " << k;
            ASSERT_EQ(unframe_all(c[echoes[k]].data), sent[k]);
            ASSERT_TRUE(c.wait(streams[k])) << round << " " << k;
            const std::string all = unframe_all(c[streams[k]].data);
            ASSERT_EQ(all.size(), 50u * 4000u);
            for (std::size_t i = 0; i < all.size(); i += 4000) ASSERT_EQ(all[i], static_cast<char>('a' + (i / 4000) % 26));
        }
    }
}

std::string mode_name(const ::testing::TestParamInfo<Mode>& i) {
    const char* link = i.param.link == Link::Tcp ? "Tcp" : i.param.link == Link::Tls ? "Tls" : "Unix";
    return std::string(i.param.reactor ? "Reactor" : "Threads") + link;
}
INSTANTIATE_TEST_SUITE_P(Hosts, GrpcServerTest,
                         ::testing::Values(Mode{false, Link::Tcp}, Mode{false, Link::Tls}, Mode{false, Link::Unix},
                                           Mode{true, Link::Tcp}, Mode{true, Link::Tls}, Mode{true, Link::Unix}),
                         mode_name);

}  // namespace
