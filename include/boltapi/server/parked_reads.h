#pragma once

// Connections whose read waits for a client that has nothing in flight. A graceful drain ends those reads, so an
// idle keep-alive client does not hold it to its deadline (G2CHK-1563).
//
// A node lives in its connection's coroutine frame. Opening and closing a connection take the list's mutex; parking
// and unparking are one atomic operation on the node, with no lock on the request path.

#include <atomic>
#include <cassert>
#include <cstdint>
#include <mutex>

#include "boltapi/net/sys_compat.h"

namespace bolt::api::http {

class ParkedReads;

class ParkedRead {
public:
    ParkedRead(ParkedReads& list, int fd) noexcept;
    ~ParkedRead();
    ParkedRead(const ParkedRead&) = delete;
    ParkedRead& operator=(const ParkedRead&) = delete;

    // Before waiting to read. The caller then checks its stop flag: the drain sets that flag before it looks here.
    void park() noexcept {
        assert(state_.load(std::memory_order_relaxed) != kParked);
        state_.store(kParked, std::memory_order_seq_cst);
    }

    // After the read, and before `fd` may be closed: once this returns the drain does not touch the descriptor.
    void unpark() noexcept {
        std::uint8_t seen = kParked;
        while (!state_.compare_exchange_weak(seen, kBusy, std::memory_order_acq_rel, std::memory_order_acquire)) {
            if (seen == kBusy) return;   // the drain ended this read
            seen = kParked;              // kEnding lasts one system call
        }
    }

private:
    friend class ParkedReads;
    static constexpr std::uint8_t kBusy = 0, kParked = 1, kEnding = 2;

    ParkedReads&              list_;
    ParkedRead*               prev_ = nullptr;
    ParkedRead*               next_ = nullptr;
    int                       fd_;
    std::atomic<std::uint8_t> state_{kBusy};
};

class ParkedReads {
public:
    // Ends every parked read: it returns 0 as if the client had closed, and the connection closes itself. What the
    // connection still writes (GOAWAY, a close frame) goes out. Returns how many it ended.
    std::uint32_t end_all() noexcept {
        std::lock_guard<std::mutex> lock(mutex_);
        std::uint32_t ended = 0;
        for (ParkedRead* r = head_; r != nullptr; r = r->next_) {
            std::uint8_t want = ParkedRead::kParked;
            if (!r->state_.compare_exchange_strong(want, ParkedRead::kEnding, std::memory_order_seq_cst)) continue;
            end_read(r->fd_);
            r->state_.store(ParkedRead::kBusy, std::memory_order_release);
            ++ended;
        }
        return ended;
    }

private:
    friend class ParkedRead;

    static void end_read(int fd) noexcept {
#ifdef _WIN32
        (void)::shutdown(static_cast<SOCKET>(fd), SD_RECEIVE);
        (void)::CancelIoEx(reinterpret_cast<HANDLE>(static_cast<std::uintptr_t>(fd)), nullptr);
#else
        (void)::shutdown(fd, SHUT_RD);
#endif
    }

    void add(ParkedRead* r) noexcept {
        std::lock_guard<std::mutex> lock(mutex_);
        r->next_ = head_;
        if (head_ != nullptr) head_->prev_ = r;
        head_ = r;
    }

    void remove(ParkedRead* r) noexcept {
        std::lock_guard<std::mutex> lock(mutex_);
        assert(r->prev_ != nullptr || head_ == r);
        (r->prev_ != nullptr ? r->prev_->next_ : head_) = r->next_;
        if (r->next_ != nullptr) r->next_->prev_ = r->prev_;
    }

    std::mutex  mutex_;
    ParkedRead* head_ = nullptr;
};

inline ParkedRead::ParkedRead(ParkedReads& list, int fd) noexcept : list_(list), fd_(fd) {
    assert(fd >= 0);
    list_.add(this);
}

// A forced stop may destroy a frame that is still parked: end_all() holds the list's mutex while it uses a node.
inline ParkedRead::~ParkedRead() { list_.remove(this); }

}  // namespace bolt::api::http
