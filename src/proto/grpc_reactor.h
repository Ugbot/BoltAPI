// gRPC calls hosted on the boltapi reactor (grpc::Config::reactor).
#pragma once
#ifdef BOLTAPI_WITH_FLIGHT_SQL

#include "boltapi/proto/grpc_server.h"

#include <memory>

namespace bolt::api::http {
class CoroUnifiedServer;
struct CoroHttpRequest;
class H2StreamWriter;
}  // namespace bolt::api::http

namespace bolt::api::proto::grpc {

class Listener;

class ReactorHost {
public:
    ReactorHost(const Config& cfg, IServiceFactory& factory) noexcept;
    ~ReactorHost();
    Status start() noexcept;
    void stop() noexcept;
    std::uint16_t local_port() const noexcept;

private:
    void serve(const http::CoroHttpRequest& r, http::H2StreamWriter& w) noexcept;
    const Config&                            cfg_;
    IServiceFactory&                         factory_;
    std::unique_ptr<Listener>                listener_;   // binds; the server accepts
    std::unique_ptr<http::CoroUnifiedServer> server_;
};

}  // namespace bolt::api::proto::grpc

#endif  // BOLTAPI_WITH_FLIGHT_SQL
