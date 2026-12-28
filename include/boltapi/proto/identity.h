// boltapi/proto/identity.h — who signed in, carried from the host's
// authenticator to its executor.
//
// The wire layers copy these bytes and never read them: what an identity is
// belongs to the host. Shared by the Postgres, Flight SQL and Neo4j Bolt
// servers.
#pragma once

#include <cassert>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <type_traits>

namespace bolt::api::proto {

struct Identity {
    static constexpr std::size_t kCapacity = 512;

    alignas(16) unsigned char bytes[kCapacity] = {};
    std::uint32_t             size = 0;            // 0: nobody signed in

    bool empty() const noexcept { return size == 0u; }

    template <typename T>
    void set(const T& who) noexcept {
        static_assert(std::is_trivially_copyable_v<T> && sizeof(T) <= kCapacity, "an identity is a small plain struct");
        std::memcpy(bytes, &who, sizeof(T));
        size = static_cast<std::uint32_t>(sizeof(T));
        assert(!empty());
    }

    // False, and *out untouched, when this holds no T.
    template <typename T>
    bool get(T* out) const noexcept {
        static_assert(std::is_trivially_copyable_v<T> && sizeof(T) <= kCapacity, "an identity is a small plain struct");
        assert(out != nullptr);
        assert(size <= kCapacity);
        if (size != sizeof(T)) return false;
        std::memcpy(static_cast<void*>(out), bytes, sizeof(T));
        return true;
    }
};

}  // namespace bolt::api::proto
