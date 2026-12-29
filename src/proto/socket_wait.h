#pragma once
// Readiness wait shared by the wire-protocol servers (Bolt, Postgres, Flight
// SQL). poll(), not select(): a process holding many files (a large MarbleDB
// opens one per SST) hands out socket fds past FD_SETSIZE, where select()
// cannot be used at all and a listener would never accept again.

#include <cassert>
#include <cerrno>

#include "boltapi/net/sys_compat.h"   // winsock, set up once; set_nonblocking

#if !defined(_WIN32)
#include <poll.h>
#include <sys/socket.h>
#endif

namespace bolt::api::proto::detail {

// 1 ready (readable, hung up or errored: the caller's read reports which),
// 0 timeout, -1 error. A signal counts as a timeout: every caller loops on its own budget.
inline int wait_readable(int fd, int timeout_ms) noexcept {
    assert(fd >= 0);
    assert(timeout_ms >= 0);
#if defined(_WIN32)
    WSAPOLLFD p{};
    p.fd = static_cast<SOCKET>(fd);
    p.events = POLLRDNORM;
    const int r = ::WSAPoll(&p, 1, timeout_ms);
#else
    pollfd p{};
    p.fd = fd;
    p.events = POLLIN;
    const int r = ::poll(&p, 1, timeout_ms);
    if (r < 0 && errno == EINTR) return 0;
#endif
    if (r < 0) return -1;
    return r > 0 ? 1 : 0;
}

// A listener guarded by wait_readable must be nonblocking. poll can report a
// connection the peer resets before accept runs; a blocking accept then parks,
// and on Linux close() does not wake it, so stop() hangs on the join.
inline int listen_nonblocking(int fd) noexcept {
    assert(fd >= 0);
    return net::sys::set_nonblocking(fd);
}

// One connection from a nonblocking listener, in blocking mode (macOS inherits
// the listener's mode, Linux does not). -1 when none was waiting.
inline int accept_blocking(int fd) noexcept {
    assert(fd >= 0);
    const int c = static_cast<int>(::accept(fd, nullptr, nullptr));
    if (c < 0) return -1;
    if (net::sys::set_nonblocking(c, false) != 0) {
        net::sys::close_socket(c);
        return -1;
    }
    assert(c >= 0);
    return c;
}

}  // namespace bolt::api::proto::detail
