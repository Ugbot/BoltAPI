// The gRPC server's listening socket: TCP (port 0 = ephemeral) or a Unix path. Shared by the thread-per-connection host,
// which accepts on it, and the reactor host, which takes the socket over.
#pragma once
#ifdef BOLTAPI_WITH_FLIGHT_SQL

#include "boltapi/net/sys_compat.h"
#include "boltapi/proto/grpc_server.h"
#include "socket_wait.h"

#include <atomic>
#include <cassert>
#include <cstdint>
#include <cstring>
#include <string>
#include <utility>
#if !defined(_WIN32)
#include <netinet/tcp.h>
#include <sys/un.h>
#include <unistd.h>
#endif

namespace bolt::api::proto::grpc {

class Listener {
public:
    Listener(std::string host, std::uint16_t port, std::string unix_path) noexcept
        : host_(std::move(host)), unix_path_(std::move(unix_path)), requested_port_(port) {}
    ~Listener() { stop(); }

    Status start() noexcept {
        net::sys::startup();
        if (!unix_path_.empty()) return start_unix();
        const int fd = static_cast<int>(::socket(AF_INET, SOCK_STREAM, 0));
        if (fd < 0) return Status(core::error_code::host_error);
        int on = 1;
        (void)::setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, reinterpret_cast<const char*>(&on),
                           sizeof(on));
        sockaddr_in addr{};
        addr.sin_family = AF_INET;
        addr.sin_port = htons(requested_port_);
        if (::inet_pton(AF_INET, host_.c_str(), &addr.sin_addr) != 1 ||
            ::bind(fd, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) != 0 ||
            ::listen(fd, 128) != 0 ||
            ::bolt::api::proto::detail::listen_nonblocking(fd) != 0) {
            net::sys::close_socket(fd);
            return Status(core::error_code::host_error);
        }
        sockaddr_in actual{};
        socklen_t alen = sizeof(actual);
        if (::getsockname(fd, reinterpret_cast<sockaddr*>(&actual), &alen) == 0) {
            port_.store(ntohs(actual.sin_port), std::memory_order_release);
        }
        fd_.store(fd, std::memory_order_release);
        return Status();
    }

    void stop() noexcept {
        const int fd = fd_.exchange(-1, std::memory_order_acq_rel);
        if (fd >= 0) net::sys::close_socket(fd);
#if !defined(_WIN32)
        if ((fd >= 0 || released_) && !unix_path_.empty()) (void)::unlink(unix_path_.c_str());
        released_ = false;
#endif
    }

    std::uint16_t local_port() const noexcept { return port_.load(std::memory_order_acquire); }

    // Hands the listening socket to the reactor, which closes it; stop() then only removes the Unix path. What accept_one()
    // sets on each connection is set here on the socket they inherit it from.
    int release_socket() noexcept {
        const int fd = fd_.exchange(-1, std::memory_order_acq_rel);
        if (fd < 0) return -1;
        released_ = true;
        if (unix_path_.empty()) {
            int one = 1;
            (void)::setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, reinterpret_cast<const char*>(&one), sizeof(one));
        } else {
            int buf = kUnixBufferBytes;
            (void)::setsockopt(fd, SOL_SOCKET, SO_SNDBUF, reinterpret_cast<const char*>(&buf), sizeof(buf));
            (void)::setsockopt(fd, SOL_SOCKET, SO_RCVBUF, reinterpret_cast<const char*>(&buf), sizeof(buf));
        }
        return fd;
    }

    Status start_unix() noexcept {
#if defined(_WIN32)
        return Status(core::error_code::host_error);
#else
        sockaddr_un addr{};
        if (unix_path_.size() >= sizeof(addr.sun_path)) return Status(core::error_code::host_error);
        const int fd = static_cast<int>(::socket(AF_UNIX, SOCK_STREAM, 0));
        if (fd < 0) return Status(core::error_code::host_error);
        addr.sun_family = AF_UNIX;
        std::memcpy(addr.sun_path, unix_path_.c_str(), unix_path_.size() + 1);
        (void)::unlink(unix_path_.c_str());
        if (::bind(fd, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) != 0 ||
            ::listen(fd, 128) != 0 ||
            ::bolt::api::proto::detail::listen_nonblocking(fd) != 0) {
            net::sys::close_socket(fd);
            return Status(core::error_code::host_error);
        }
        port_.store(0, std::memory_order_release);
        fd_.store(fd, std::memory_order_release);
        return Status();
#endif
    }

    int accept_one(int timeout_ms) noexcept {
        const int fd = fd_.load(std::memory_order_acquire);
        if (fd < 0) return -1;
        if (::bolt::api::proto::detail::wait_readable(fd, timeout_ms) <= 0) return -1;
        if (fd_.load(std::memory_order_acquire) < 0) return -1;
        const int c = ::bolt::api::proto::detail::accept_blocking(fd);
        if (c >= 0 && !unix_path_.empty()) {
            // macOS Unix sockets default to 8 KiB buffers: a large result
            // would take a syscall per few KiB. Ask for 4 MiB each way.
            int buf = kUnixBufferBytes;
            (void)::setsockopt(c, SOL_SOCKET, SO_SNDBUF, reinterpret_cast<const char*>(&buf), sizeof(buf));
            (void)::setsockopt(c, SOL_SOCKET, SO_RCVBUF, reinterpret_cast<const char*>(&buf), sizeof(buf));
        }
        if (c >= 0 && unix_path_.empty()) {
            int one = 1;
            (void)::setsockopt(c, IPPROTO_TCP, TCP_NODELAY, reinterpret_cast<const char*>(&one),
                               sizeof(one));
        }
        return c;
    }

private:
    static constexpr int kUnixBufferBytes = 4 << 20;
    bool                       released_ = false;
    std::string                host_;
    std::string                unix_path_;
    std::uint16_t              requested_port_;
    std::atomic<int>           fd_{-1};
    std::atomic<std::uint16_t> port_{0};
};

}  // namespace bolt::api::proto::grpc

#endif  // BOLTAPI_WITH_FLIGHT_SQL
