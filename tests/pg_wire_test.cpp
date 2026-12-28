// tests/pg_wire_test.cpp — Postgres wire protocol: codec units + the
// Extended Query state machine driven by a hand-rolled raw-socket client.
// The real-driver half (psycopg 3 / pgJDBC) is pg_wire_driver_conformance.py.

#include "boltapi/boltapi_limits.h"
#include "boltapi/proto/postgres_wire.h"
#include "boltapi/proto/postgres_wire_codec.h"
#include "pg_wire_echo_executor.h"

#include <gtest/gtest.h>

#include "boltapi/net/sys_compat.h"

#include <cstring>
#include <string>
#include <vector>

namespace pg = bolt::api::proto::pgwire;

namespace {

std::string subst(std::string_view sql, std::vector<pg::BoundParam> ps,
                  pg::CodecError* err_out = nullptr) {
    char out[4096];
    std::size_t n = 0;
    pg::CodecError err;
    const bool ok = pg::substitute_params(sql, ps.data(), static_cast<std::uint32_t>(ps.size()),
                                          out, sizeof(out), n, err);
    if (err_out != nullptr) *err_out = err;
    return ok ? std::string(out, n) : std::string("!") + err.sqlstate;
}

pg::BoundParam text(std::string_view v, std::int32_t oid = 0) {
    pg::BoundParam p;
    p.bytes = v;
    p.type_oid = oid;
    return p;
}

pg::BoundParam null_param() {
    pg::BoundParam p;
    p.is_null = true;
    return p;
}

}  // namespace

TEST(PgWireCodec, SubstitutesOutsideQuotesAndComments) {
    EXPECT_EQ(subst("select $1, '$1', \"$1\", $2 -- $1\n/* $2 */ $$ $1 $$",
                    {text("a'b"), text("7", pg::oid::kInt4)}),
              "select 'a''b', '$1', \"$1\", 7 -- $1\n/* $2 */ $$ $1 $$");
    EXPECT_EQ(subst("x$1 $tag$ $1 $tag$ $1", {text("v")}), "x$1 $tag$ $1 $tag$ 'v'");
    EXPECT_EQ(subst("E'\\' $1' $1", {text("q")}), "E'\\' $1' 'q'");
}

TEST(PgWireCodec, TypedLiterals) {
    EXPECT_EQ(subst("a - $1", {text("-5", pg::oid::kInt8)}), "a - (-5)");
    EXPECT_EQ(subst("$1", {text("1.25e3", pg::oid::kFloat8)}), "1.25e3");
    EXPECT_EQ(subst("$1", {text("yes", pg::oid::kBool)}), "TRUE");
    EXPECT_EQ(subst("$1", {text("2024-01-31", pg::oid::kDate)}), "DATE '2024-01-31'");
    EXPECT_EQ(subst("$1", {null_param()}), "NULL");
    EXPECT_EQ(subst("$1", {text("1; drop table t", pg::oid::kInt4)}), "!22P02");
    EXPECT_EQ(subst("$1", {text("maybe", pg::oid::kBool)}), "!22P02");
    EXPECT_EQ(subst("$2", {text("1")}), "!42P02");
    EXPECT_EQ(subst("$1", {text(std::string_view("a\0b", 3))}), "!22021");
}

TEST(PgWireCodec, BinaryParams) {
    const std::uint8_t i4[] = {0xff, 0xff, 0xff, 0xfe};           // -2
    const std::uint8_t d[] = {0x00, 0x00, 0x21, 0xf5};             // 2023-10-20 (8693)
    // numeric -1234.5670: ndigits 3, weight 0, sign neg, dscale 4, [1234,5670]
    const std::uint8_t num[] = {0, 2, 0, 0, 0x40, 0, 0, 4, 0x04, 0xd2, 0x16, 0x26};
    pg::BoundParam a; a.bytes = {reinterpret_cast<const char*>(i4), 4}; a.type_oid = pg::oid::kInt4; a.binary = true;
    pg::BoundParam b; b.bytes = {reinterpret_cast<const char*>(d), 4}; b.type_oid = pg::oid::kDate; b.binary = true;
    pg::BoundParam c; c.bytes = {reinterpret_cast<const char*>(num), sizeof(num)}; c.type_oid = pg::oid::kNumeric; c.binary = true;
    EXPECT_EQ(subst("$1 $2 $3", {a, b, c}), "(-2) DATE '2023-10-20' (-1234.5670)");
    pg::BoundParam bad; bad.bytes = "xyz"; bad.type_oid = 2950; bad.binary = true;   // uuid
    EXPECT_EQ(subst("$1", {bad}), "!0A000");
}

TEST(PgWireCodec, BinaryResults) {
    std::uint8_t out[64];
    std::size_t n = 0;
    pg::CodecError e;
    ASSERT_TRUE(pg::text_to_binary_result("-42", pg::oid::kInt8, out, sizeof(out), n, e));
    ASSERT_EQ(n, 8u);
    EXPECT_EQ(out[7], 0xd6);
    EXPECT_EQ(out[0], 0xff);
    ASSERT_TRUE(pg::text_to_binary_result("2024-02-29", pg::oid::kDate, out, sizeof(out), n, e));
    EXPECT_EQ(n, 4u);   // 8825 days after 2000-01-01
    EXPECT_EQ((out[2] << 8) | out[3], 8825);
    ASSERT_TRUE(pg::text_to_binary_result("-12.3450", pg::oid::kNumeric, out, sizeof(out), n, e));
    const std::uint8_t want[] = {0, 2, 0, 0, 0x40, 0, 0, 4, 0, 12, 0x0d, 0x7a};
    ASSERT_EQ(n, sizeof(want));
    EXPECT_EQ(std::memcmp(out, want, n), 0);
    ASSERT_TRUE(pg::text_to_binary_result("2024-02-29 01:02:03.5", pg::oid::kTimestamp,
                                          out, sizeof(out), n, e));
    ASSERT_EQ(n, 8u);
    std::uint64_t us = 0;
    for (int i = 0; i < 8; ++i) us = (us << 8) | out[i];
    EXPECT_EQ(static_cast<std::int64_t>(us), 8825LL * 86400000000LL + 3723500000LL);
    ASSERT_TRUE(pg::text_to_binary_result("1999-12-31 23:59:59", pg::oid::kTimestamp,
                                          out, sizeof(out), n, e));
    us = 0;
    for (int i = 0; i < 8; ++i) us = (us << 8) | out[i];
    EXPECT_EQ(static_cast<std::int64_t>(us), -1000000LL);
    EXPECT_FALSE(pg::text_to_binary_result("2024-02-29 1:02:03", pg::oid::kTimestamp,
                                           out, sizeof(out), n, e));
    EXPECT_FALSE(pg::text_to_binary_result("abc", pg::oid::kInt4, out, sizeof(out), n, e));
    EXPECT_FALSE(pg::text_to_binary_result("{}", 3802, out, sizeof(out), n, e));   // jsonb
    EXPECT_STREQ(e.sqlstate, "0A000");
}

// ---------------------------------------------------------------------------
// Raw-socket client.
// ---------------------------------------------------------------------------
namespace {

struct Msg {
    char type;
    std::string body;
};

class PgClient {
public:
    ~PgClient() { if (fd_ >= 0) bolt::api::net::sys::close_socket(fd_); }

    // With a password, answers the cleartext challenge.
    bool connect(std::uint16_t port, const std::string& user = "t", const std::string& password = "") {
        bolt::api::net::sys::startup();
        fd_ = static_cast<int>(::socket(AF_INET, SOCK_STREAM, 0));
        sockaddr_in a{};
        a.sin_family = AF_INET;
        a.sin_port = htons(port);
        ::inet_pton(AF_INET, "127.0.0.1", &a.sin_addr);
        if (::connect(fd_, reinterpret_cast<sockaddr*>(&a), sizeof(a)) != 0) return false;
        timeval tv{5, 0};
        (void)::setsockopt(fd_, SOL_SOCKET, SO_RCVTIMEO, reinterpret_cast<const char*>(&tv), sizeof(tv));
        std::string body;
        put32(body, 196608);
        body += cstr("user") + cstr(user) + std::string(1, '\0');
        std::string pkt;
        put32(pkt, static_cast<std::int32_t>(body.size() + 4));
        pkt += body;
        if (!send_raw(pkt)) return false;
        if (!password.empty()) {
            std::uint8_t challenge[9];
            if (!recv_raw(challenge, sizeof(challenge)) || challenge[0] != 'R') return false;
            std::string answer(1, 'p');
            put32(answer, static_cast<std::int32_t>(password.size() + 5));
            if (!send_raw(answer + cstr(password))) return false;
        }
        return !read_until_ready().empty();
    }

    void msg(char type, const std::string& body) {
        out_ += type;
        put32(out_, static_cast<std::int32_t>(body.size() + 4));
        out_ += body;
    }
    void parse(const std::string& name, const std::string& sql, std::vector<std::int32_t> oids = {}) {
        std::string b = cstr(name) + cstr(sql);
        put16(b, static_cast<std::int16_t>(oids.size()));
        for (auto o : oids) put32(b, o);
        msg('P', b);
    }
    // params: nullptr-marked by `nulls`; fmt applies to all params; rfmt per result.
    void bind(const std::string& portal, const std::string& stmt,
              std::vector<std::string> params, std::int16_t fmt = 0,
              std::vector<std::int16_t> rfmt = {}) {
        std::string b = cstr(portal) + cstr(stmt);
        put16(b, 1);
        put16(b, fmt);
        put16(b, static_cast<std::int16_t>(params.size()));
        for (auto& p : params) {
            if (p == "<NULL>") { put32(b, -1); continue; }
            put32(b, static_cast<std::int32_t>(p.size()));
            b += p;
        }
        put16(b, static_cast<std::int16_t>(rfmt.size()));
        for (auto f : rfmt) put16(b, f);
        msg('B', b);
    }
    void describe(char kind, const std::string& name) { msg('D', std::string(1, kind) + cstr(name)); }
    void execute(const std::string& portal, std::int32_t max_rows = 0) {
        std::string b = cstr(portal);
        put32(b, max_rows);
        msg('E', b);
    }
    void close(char kind, const std::string& name) { msg('C', std::string(1, kind) + cstr(name)); }
    void sync() { msg('S', ""); }

    // Flush queued messages and read replies through ReadyForQuery.
    std::vector<Msg> roundtrip() {
        const bool sent = send_raw(out_);
        out_.clear();
        if (!sent) return {};
        return read_until_ready();
    }

    static std::string types(const std::vector<Msg>& ms) {
        std::string s;
        for (auto& m : ms) s += m.type;
        return s;
    }

    // DataRow column 0 as text.
    static std::string col0(const Msg& m) {
        const auto* p = reinterpret_cast<const std::uint8_t*>(m.body.data());
        const std::int32_t len = (p[2] << 24) | (p[3] << 16) | (p[4] << 8) | p[5];
        return len < 0 ? "<NULL>" : m.body.substr(6, static_cast<std::size_t>(len));
    }
    static std::string sqlstate(const Msg& m) {
        const auto pos = m.body.find(std::string("\0C", 2));
        return pos == std::string::npos ? "" : m.body.substr(pos + 2, 5);
    }

private:
    static std::string cstr(const std::string& s) { return s + std::string(1, '\0'); }
    static void put16(std::string& s, std::int16_t v) {
        s += static_cast<char>((v >> 8) & 0xff);
        s += static_cast<char>(v & 0xff);
    }
    static void put32(std::string& s, std::int32_t v) {
        for (int k = 3; k >= 0; --k) s += static_cast<char>((v >> (8 * k)) & 0xff);
    }
    bool send_raw(const std::string& s) {
        std::size_t sent = 0;
        while (sent < s.size()) {
            const ssize_t w = bolt::api::net::sys::send_bytes(fd_, s.data() + sent, s.size() - sent);
            if (w <= 0) return false;
            sent += static_cast<std::size_t>(w);
        }
        return true;
    }
    bool recv_raw(void* p, std::size_t n) {
        auto* b = static_cast<std::uint8_t*>(p);
        std::size_t g = 0;
        while (g < n) {
            const ssize_t r = bolt::api::net::sys::recv_bytes(fd_, b + g, n - g);
            if (r <= 0) return false;
            g += static_cast<std::size_t>(r);
        }
        return true;
    }
    std::vector<Msg> read_until_ready() {
        std::vector<Msg> out;
        for (int i = 0; i < 10000; ++i) {
            std::uint8_t h[5];
            if (!recv_raw(h, 5)) return {};
            const std::int32_t len = (h[1] << 24) | (h[2] << 16) | (h[3] << 8) | h[4];
            std::string body(static_cast<std::size_t>(len - 4), '\0');
            if (len > 4 && !recv_raw(body.data(), body.size())) return {};
            out.push_back({static_cast<char>(h[0]), body});
            if (h[0] == 'Z') break;
        }
        return out;
    }

    int fd_ = -1;
    std::string out_;
};

class PgWire : public ::testing::Test {
protected:
    void SetUp() override {
        pg::Config cfg;
        cfg.port = 0;
        cfg.max_connections = 1;
        cfg.accept_poll_ms = 20;
        cfg.max_prepared_statements = 3;
        cfg.max_portals = 2;
        proto_ = std::make_unique<pg::Protocol>(cfg, factory_);
        ASSERT_FALSE(proto_->start_background().is_err());
        ASSERT_TRUE(c_.connect(proto_->local_port()));
    }
    void TearDown() override { proto_->stop(); }

    boltapi_test::PgEchoFactory factory_;
    std::unique_ptr<pg::Protocol> proto_;
    PgClient c_;
};

}  // namespace

TEST_F(PgWire, UnnamedParseBindDescribeExecute) {
    c_.parse("", "select $1, $2", {pg::oid::kInt4, 0});
    c_.bind("", "", {"5", "it's"});
    c_.describe('P', "");
    c_.execute("");
    c_.sync();
    const auto r = c_.roundtrip();
    ASSERT_EQ(PgClient::types(r), "12TDCZ");
    EXPECT_EQ(PgClient::col0(r[3]), "select 5, 'it''s'");
    EXPECT_EQ(r[4].body, std::string("SELECT 1\0", 9));
}

TEST_F(PgWire, NamedStatementReusedAcrossBinds) {
    c_.parse("s1", "select $1", {pg::oid::kInt8});
    c_.describe('S', "s1");
    c_.sync();
    auto r = c_.roundtrip();
    ASSERT_EQ(PgClient::types(r), "1tTZ");   // ParameterDescription + RowDescription
    EXPECT_EQ(factory_.last->executes, 0);   // describe never Executes
    for (int k = 1; k <= 2; ++k) {
        c_.bind("", "s1", {std::to_string(k * 10)});
        c_.execute("");
        c_.sync();
        r = c_.roundtrip();
        ASSERT_EQ(PgClient::types(r), "2DCZ");
        EXPECT_EQ(PgClient::col0(r[1]), "select " + std::to_string(k * 10));
    }
    c_.close('S', "s1");
    c_.bind("", "s1", {"1"});
    c_.sync();
    r = c_.roundtrip();
    ASSERT_EQ(PgClient::types(r), "3EZ");
    EXPECT_EQ(PgClient::sqlstate(r[1]), "26000");
}

TEST_F(PgWire, DescribeStatementOfWriteIsNoData) {
    c_.parse("", "ddl insert into t values ($1)");
    c_.describe('S', "");
    c_.sync();
    const auto r = c_.roundtrip();
    ASSERT_EQ(PgClient::types(r), "1tnZ");
    EXPECT_EQ(factory_.last->executes + factory_.last->describes, 0);
}

TEST_F(PgWire, MaxRowsSuspendsAndResumes) {
    c_.parse("", "rows 5");
    c_.bind("", "", {});
    c_.execute("", 2);
    c_.execute("", 2);
    c_.execute("", 2);
    c_.sync();
    const auto r = c_.roundtrip();
    ASSERT_EQ(PgClient::types(r), "12DDsDDsDCZ");
    EXPECT_EQ(PgClient::col0(r[8]), "5");
    EXPECT_EQ(factory_.last->executes, 1);
}

TEST_F(PgWire, ErrorDiscardsUntilSyncThenRecovers) {
    c_.parse("", "fail now");
    c_.bind("", "", {});
    c_.execute("");
    c_.parse("x", "select 1");   // must be skipped: still in the failed batch
    c_.sync();
    auto r = c_.roundtrip();
    ASSERT_EQ(PgClient::types(r), "12EZ");
    EXPECT_EQ(PgClient::sqlstate(r[2]), "42601");
    c_.bind("", "x", {});
    c_.sync();
    r = c_.roundtrip();
    ASSERT_EQ(PgClient::types(r), "EZ");        // "x" was never created
    EXPECT_EQ(PgClient::sqlstate(r[0]), "26000");
    c_.parse("", "select 2");
    c_.bind("", "", {});
    c_.execute("");
    c_.sync();
    r = c_.roundtrip();
    ASSERT_EQ(PgClient::types(r), "12DCZ");
}

TEST_F(PgWire, BinaryResultFormats) {
    c_.parse("", "types");
    c_.bind("", "", {}, 0, {1});   // all columns binary
    c_.describe('P', "");
    c_.execute("");
    c_.sync();
    const auto r = c_.roundtrip();
    ASSERT_EQ(PgClient::types(r), "12TDCZ");
    const std::string& row = r[3].body;
    // int8 -42, 8 bytes big-endian.
    ASSERT_GE(row.size(), 14u);
    EXPECT_EQ(static_cast<std::uint8_t>(row[5]), 8u);
    EXPECT_EQ(static_cast<std::uint8_t>(row[13]), 0xd6u);
    // Last column is NULL (-1).
    EXPECT_EQ(row.substr(row.size() - 4), std::string("\xff\xff\xff\xff", 4));
}

TEST_F(PgWire, SlotExhaustionIsNamedNotEvicted) {
    c_.parse("a", "select 1");
    c_.parse("b", "select 2");
    c_.parse("c", "select 3");      // 3 slots incl. unnamed -> 2 named max
    c_.sync();
    auto r = c_.roundtrip();
    ASSERT_EQ(PgClient::types(r), "11EZ");
    EXPECT_EQ(PgClient::sqlstate(r[2]), "53000");
    c_.bind("", "a", {});
    c_.execute("");
    c_.sync();
    r = c_.roundtrip();
    ASSERT_EQ(PgClient::types(r), "2DCZ");
    EXPECT_EQ(PgClient::col0(r[1]), "select 1");
}

TEST_F(PgWire, DisplacedPortalIsRefused) {
    c_.parse("", "rows 4");
    c_.bind("p1", "", {});
    c_.execute("p1", 1);
    c_.parse("", "rows 3");
    c_.bind("", "", {});
    c_.execute("");
    c_.execute("p1", 1);
    c_.sync();
    const auto r = c_.roundtrip();
    ASSERT_EQ(PgClient::types(r), "12Ds12DDDCEZ");
    EXPECT_EQ(PgClient::sqlstate(r[10]), "55000");
}

TEST_F(PgWire, SimpleQueryStillWorksAfterExtended) {
    c_.parse("", "select $1", {pg::oid::kText});
    c_.bind("", "", {"<NULL>"});
    c_.execute("");
    c_.sync();
    auto r = c_.roundtrip();
    ASSERT_EQ(PgClient::types(r), "12DCZ");
    EXPECT_EQ(PgClient::col0(r[2]), "select NULL");
    c_.msg('Q', std::string("hello\0", 6));
    r = c_.roundtrip();
    ASSERT_EQ(PgClient::types(r), "TDCZ");
    EXPECT_EQ(PgClient::col0(r[1]), "hello");
}

TEST(PgWireCodec, SessionCommands) {
    const char* tag = nullptr;
    pg::CodecError e;
    EXPECT_EQ(pg::classify_session_command("SET extra_float_digits = 3", tag, e),
              pg::SessionCommand::Accepted);
    EXPECT_STREQ(tag, "SET");
    EXPECT_EQ(pg::classify_session_command("set application_name to 'x y'", tag, e),
              pg::SessionCommand::Accepted);
    EXPECT_EQ(pg::classify_session_command("SET TIME ZONE 'UTC'", tag, e),
              pg::SessionCommand::Accepted);
    EXPECT_EQ(pg::classify_session_command("SET TIME ZONE 'America/New_York'", tag, e),
              pg::SessionCommand::Refused);
    EXPECT_EQ(pg::classify_session_command("SET search_path = other", tag, e),
              pg::SessionCommand::Refused);
    EXPECT_STREQ(e.sqlstate, "0A000");
    EXPECT_EQ(pg::classify_session_command("RESET ALL;", tag, e), pg::SessionCommand::Accepted);
    EXPECT_EQ(pg::classify_session_command("select 1", tag, e), pg::SessionCommand::NotSession);
    EXPECT_EQ(pg::classify_session_command("settings", tag, e), pg::SessionCommand::NotSession);
}

TEST(PgWireCodec, ShowCommands) {
    pg::ShowAnswer a;
    pg::CodecError e;
    EXPECT_EQ(pg::classify_show_command("show standard_conforming_strings", "14.9", a, e),
              pg::ShowCommand::Answered);
    EXPECT_STREQ(a.column, "standard_conforming_strings");
    EXPECT_EQ(a.value, "on");
    EXPECT_EQ(pg::classify_show_command("show transaction isolation level", "14.9", a, e),
              pg::ShowCommand::Answered);
    EXPECT_STREQ(a.column, "transaction_isolation");
    EXPECT_EQ(a.value, "read committed");
    EXPECT_EQ(pg::classify_show_command("SHOW\tTIME  ZONE;", "14.9", a, e),
              pg::ShowCommand::Answered);
    EXPECT_STREQ(a.column, "TimeZone");
    EXPECT_EQ(pg::classify_show_command("SHOW \"datestyle\"", "14.9", a, e),
              pg::ShowCommand::Answered);
    EXPECT_EQ(a.value, "ISO, MDY");
    EXPECT_EQ(pg::classify_show_command("show server_version", "14.9", a, e),
              pg::ShowCommand::Answered);
    EXPECT_EQ(a.value, "14.9");
    EXPECT_EQ(pg::classify_show_command("SHOW search_path", "14.9", a, e),
              pg::ShowCommand::Refused);
    EXPECT_STREQ(e.sqlstate, "42704");
    EXPECT_EQ(pg::classify_show_command("SHOW ALL", "14.9", a, e), pg::ShowCommand::Refused);
    EXPECT_STREQ(e.sqlstate, "0A000");
    EXPECT_EQ(pg::classify_show_command("select 1", "14.9", a, e), pg::ShowCommand::NotShow);
    EXPECT_EQ(pg::classify_show_command("showcase", "14.9", a, e), pg::ShowCommand::NotShow);
}

TEST_F(PgWire, ShowIsAnsweredByTheWireLayer) {
    c_.msg('Q', std::string("show standard_conforming_strings\0", 33));
    auto r = c_.roundtrip();
    ASSERT_EQ(PgClient::types(r), "TDCZ");
    EXPECT_EQ(PgClient::col0(r[1]), "on");
    c_.parse("", "SHOW transaction isolation level");
    c_.bind("", "", {});
    c_.describe('P', "");
    c_.execute("");
    c_.sync();
    r = c_.roundtrip();
    ASSERT_EQ(PgClient::types(r), "12TDCZ");
    EXPECT_EQ(PgClient::col0(r[3]), "read committed");
    EXPECT_EQ(factory_.last->executes, 0);
    c_.msg('Q', std::string("show nonsense\0", 14));
    r = c_.roundtrip();
    ASSERT_EQ(PgClient::types(r), "EZ");
}

TEST_F(PgWire, SetIsAnsweredByTheWireLayer) {
    c_.parse("", "SET application_name = 'x'");
    c_.bind("", "", {});
    c_.describe('P', "");
    c_.execute("");
    c_.sync();
    auto r = c_.roundtrip();
    ASSERT_EQ(PgClient::types(r), "12nCZ");
    EXPECT_EQ(r[3].body, std::string("SET\0", 4));
    EXPECT_EQ(factory_.last->executes, 0);
    c_.msg('Q', std::string("SET search_path = elsewhere\0", 28));
    r = c_.roundtrip();
    ASSERT_EQ(PgClient::types(r), "EZ");
    EXPECT_EQ(PgClient::sqlstate(r[0]), "0A000");
}

TEST(PgWireCodec, TransactionCommands) {
    bool ro = true;
    pg::CodecError e;
    EXPECT_EQ(pg::classify_transaction_command("BEGIN", ro, e), pg::TxCommand::Begin);
    EXPECT_FALSE(ro);
    EXPECT_EQ(pg::classify_transaction_command("begin read only;", ro, e), pg::TxCommand::Begin);
    EXPECT_TRUE(ro);
    EXPECT_EQ(pg::classify_transaction_command(
                  "START TRANSACTION ISOLATION LEVEL READ COMMITTED, READ WRITE", ro, e),
              pg::TxCommand::Begin);
    EXPECT_FALSE(ro);
    EXPECT_EQ(pg::classify_transaction_command("BEGIN ISOLATION LEVEL SERIALIZABLE", ro, e),
              pg::TxCommand::Refused);
    EXPECT_STREQ(e.sqlstate, "0A000");
    EXPECT_EQ(pg::classify_transaction_command("commit", ro, e), pg::TxCommand::Commit);
    EXPECT_EQ(pg::classify_transaction_command("END TRANSACTION", ro, e), pg::TxCommand::Commit);
    EXPECT_EQ(pg::classify_transaction_command("COMMIT AND NO CHAIN", ro, e), pg::TxCommand::Commit);
    EXPECT_EQ(pg::classify_transaction_command("ROLLBACK WORK", ro, e), pg::TxCommand::Rollback);
    EXPECT_EQ(pg::classify_transaction_command("abort", ro, e), pg::TxCommand::Rollback);
    std::string_view sp;
    EXPECT_EQ(pg::classify_transaction_command("ROLLBACK TO SAVEPOINT s", ro, e, &sp),
              pg::TxCommand::RollbackTo);
    EXPECT_EQ(sp, "s");
    EXPECT_EQ(pg::classify_transaction_command("SAVEPOINT \"_pg3_1\"", ro, e, &sp),
              pg::TxCommand::Savepoint);
    EXPECT_EQ(sp, "\"_pg3_1\"");
    EXPECT_EQ(pg::classify_transaction_command("release savepoint a", ro, e, &sp),
              pg::TxCommand::Release);
    EXPECT_EQ(pg::classify_transaction_command("RELEASE a", ro, e, &sp), pg::TxCommand::Release);
    EXPECT_EQ(pg::classify_transaction_command("SAVEPOINT a b", ro, e), pg::TxCommand::Refused);
    EXPECT_EQ(pg::classify_transaction_command("SAVEPOINT \"a\"\"b\"", ro, e),
              pg::TxCommand::None);
    EXPECT_EQ(pg::classify_transaction_command("COMMIT AND CHAIN", ro, e), pg::TxCommand::Refused);
    EXPECT_EQ(pg::classify_transaction_command("PREPARE TRANSACTION 'x'", ro, e),
              pg::TxCommand::Refused);
    EXPECT_EQ(pg::classify_transaction_command("BEGIN; select 1", ro, e), pg::TxCommand::None);
    EXPECT_EQ(pg::classify_transaction_command("select 1", ro, e), pg::TxCommand::None);
    EXPECT_EQ(pg::classify_transaction_command("beginning", ro, e), pg::TxCommand::None);
    EXPECT_EQ(pg::classify_transaction_command("PREPARE p AS select 1", ro, e),
              pg::TxCommand::None);
    EXPECT_EQ(pg::classify_transaction_command("COMMIT PREPARED 'x'", ro, e),
              pg::TxCommand::Refused);
    EXPECT_EQ(pg::classify_transaction_command("ROLLBACK TO s", ro, e),
              pg::TxCommand::RollbackTo);
}

namespace {
char ready_status(const std::vector<Msg>& r) {
    return r.empty() || r.back().type != 'Z' || r.back().body.empty() ? '?' : r.back().body[0];
}
}  // namespace

TEST_F(PgWire, SimpleQueryTransactionBlock) {
    c_.msg('Q', std::string("BEGIN\0", 6));
    auto r = c_.roundtrip();
    ASSERT_EQ(PgClient::types(r), "CZ");
    EXPECT_EQ(r[0].body, std::string("BEGIN\0", 6));
    EXPECT_EQ(ready_status(r), 'T');
    c_.msg('Q', std::string("select 1\0", 9));
    r = c_.roundtrip();
    ASSERT_EQ(PgClient::types(r), "TDCZ");
    EXPECT_EQ(ready_status(r), 'T');
    c_.msg('Q', std::string("COMMIT\0", 7));
    r = c_.roundtrip();
    ASSERT_EQ(PgClient::types(r), "CZ");
    EXPECT_EQ(r[0].body, std::string("COMMIT\0", 7));
    EXPECT_EQ(ready_status(r), 'I');
    EXPECT_EQ(factory_.last->executes, 1);   // BEGIN/COMMIT never reach the engine
    c_.msg('Q', std::string("ROLLBACK\0", 9));   // outside a block: warning only
    r = c_.roundtrip();
    ASSERT_EQ(PgClient::types(r), "NCZ");
    EXPECT_EQ(PgClient::sqlstate(r[0]), "25P01");
    EXPECT_EQ(ready_status(r), 'I');
}

TEST_F(PgWire, FailedBlockRefusesUntilEnd) {
    c_.msg('Q', std::string("BEGIN\0", 6));
    (void)c_.roundtrip();
    c_.msg('Q', std::string("SET search_path = x\0", 20));   // an error, no write
    auto r = c_.roundtrip();
    ASSERT_EQ(PgClient::types(r), "EZ");
    EXPECT_EQ(ready_status(r), 'E');
    c_.msg('Q', std::string("select 1\0", 9));
    r = c_.roundtrip();
    ASSERT_EQ(PgClient::types(r), "EZ");
    EXPECT_EQ(PgClient::sqlstate(r[0]), "25P02");
    EXPECT_EQ(ready_status(r), 'E');
    c_.msg('Q', std::string("COMMIT\0", 7));   // a failed block commits as ROLLBACK
    r = c_.roundtrip();
    ASSERT_EQ(PgClient::types(r), "CZ");
    EXPECT_EQ(r[0].body, std::string("ROLLBACK\0", 9));
    EXPECT_EQ(ready_status(r), 'I');
}

TEST_F(PgWire, SavepointsDiscardQueuedWrites) {
    const auto q = [&](const char* sql) {
        c_.msg('Q', std::string(sql, std::strlen(sql) + 1));
        return c_.roundtrip();
    };
    auto r = q("SAVEPOINT a");                        // outside a block
    ASSERT_EQ(PgClient::types(r), "EZ");
    EXPECT_EQ(PgClient::sqlstate(r[0]), "25P01");
    (void)q("BEGIN");
    r = q("SAVEPOINT \"_pg3_1\"");
    ASSERT_EQ(PgClient::types(r), "CZ");
    EXPECT_EQ(r[0].body, std::string("SAVEPOINT\0", 10));
    r = q("SET search_path = x");                     // fails the block
    EXPECT_EQ(ready_status(r), 'E');
    r = q("ROLLBACK TO \"_pg3_1\"");
    ASSERT_EQ(PgClient::types(r), "CZ");
    EXPECT_EQ(r[0].body, std::string("ROLLBACK\0", 9));
    EXPECT_EQ(ready_status(r), 'T');
    r = q("RELEASE \"_pg3_1\"");
    ASSERT_EQ(PgClient::types(r), "CZ");
    EXPECT_EQ(r[0].body, std::string("RELEASE\0", 8));
    r = q("RELEASE \"_pg3_1\"");
    ASSERT_EQ(PgClient::types(r), "EZ");
    EXPECT_EQ(PgClient::sqlstate(r[0]), "3B001");
    (void)q("ROLLBACK");
    (void)q("BEGIN");
    (void)q("ddl keep1");
    (void)q("SAVEPOINT A");
    r = q("ddl undo1");
    ASSERT_EQ(PgClient::types(r), "CZ");
    EXPECT_EQ(r[0].body, std::string("OK\0", 3));
    (void)q("SAVEPOINT b");
    (void)q("ddl undo2");
    r = q("rollback to savepoint a");
    ASSERT_EQ(PgClient::types(r), "CZ");
    EXPECT_EQ(r[0].body, std::string("ROLLBACK\0", 9));
    EXPECT_EQ(ready_status(r), 'T');
    r = q("ROLLBACK TO b");                           // released by rolling back to a
    ASSERT_EQ(PgClient::types(r), "EZ");
    EXPECT_EQ(PgClient::sqlstate(r[0]), "3B001");
    (void)q("ROLLBACK TO a");
    (void)q("ddl keep2");
    r = q("COMMIT");
    ASSERT_EQ(PgClient::types(r), "CZ");
    EXPECT_EQ(r[0].body, std::string("COMMIT\0", 7));
    EXPECT_EQ(ready_status(r), 'I');
    EXPECT_EQ(factory_.last->applied, "ddl keep1;ddl keep2;");
}

TEST_F(PgWire, RollbackDiscardsQueuedWrites) {
    const auto q = [&](const char* sql) {
        c_.msg('Q', std::string(sql, std::strlen(sql) + 1));
        return c_.roundtrip();
    };
    (void)q("BEGIN");
    auto r = q("ddl insert");
    ASSERT_EQ(PgClient::types(r), "CZ");
    EXPECT_EQ(ready_status(r), 'T');
    EXPECT_EQ(factory_.last->executes, 0);   // queued, not run
    r = q("ROLLBACK");
    ASSERT_EQ(PgClient::types(r), "CZ");
    EXPECT_EQ(r[0].body, std::string("ROLLBACK\0", 9));
    EXPECT_EQ(ready_status(r), 'I');
    EXPECT_EQ(factory_.last->executes, 0);
    (void)q("BEGIN");
    (void)q("ddl a");
    (void)q("SET search_path = x");         // fails the block
    r = q("COMMIT");                        // a failed block commits as ROLLBACK
    ASSERT_EQ(PgClient::types(r), "CZ");
    EXPECT_EQ(r[0].body, std::string("ROLLBACK\0", 9));
    EXPECT_EQ(factory_.last->executes, 0);
    (void)q("BEGIN READ ONLY");
    r = q("ddl insert");
    ASSERT_EQ(PgClient::types(r), "EZ");
    EXPECT_EQ(PgClient::sqlstate(r[0]), "25006");
    r = q("ROLLBACK");
    ASSERT_EQ(PgClient::types(r), "CZ");
    EXPECT_EQ(ready_status(r), 'I');
    EXPECT_EQ(factory_.last->executes, 0);
    EXPECT_EQ(factory_.last->applied, "");
}

TEST_F(PgWire, CommitRunsQueuedWritesInOrder) {
    const auto q = [&](const char* sql) {
        c_.msg('Q', std::string(sql, std::strlen(sql) + 1));
        return c_.roundtrip();
    };
    (void)q("BEGIN");
    auto r = q("select 1");                  // a read before any write runs
    ASSERT_EQ(PgClient::types(r), "TDCZ");
    (void)q("ddl one");
    (void)q("ddl two");
    r = q("select 2");                       // could not see the queued writes
    ASSERT_EQ(PgClient::types(r), "EZ");
    EXPECT_EQ(PgClient::sqlstate(r[0]), "0A000");
    EXPECT_EQ(ready_status(r), 'E');
    r = q("COMMIT");
    EXPECT_EQ(r[0].body, std::string("ROLLBACK\0", 9));
    EXPECT_EQ(factory_.last->applied, "");
    (void)q("BEGIN");
    (void)q("ddl one");
    (void)q("ddl two");
    r = q("DECLARE c CURSOR FOR select rows 3");
    ASSERT_EQ(PgClient::types(r), "EZ");
    EXPECT_EQ(PgClient::sqlstate(r[0]), "0A000");
    (void)q("ROLLBACK");
    (void)q("BEGIN");
    (void)q("ddl one");
    (void)q("ddl two");
    r = q("COMMIT");
    ASSERT_EQ(PgClient::types(r), "CZ");
    EXPECT_EQ(r[0].body, std::string("COMMIT\0", 7));
    EXPECT_EQ(factory_.last->applied, "ddl one;ddl two;");
    r = q("select 3");                       // the connection is usable afterwards
    ASSERT_EQ(PgClient::types(r), "TDCZ");
    EXPECT_EQ(ready_status(r), 'I');
}

TEST_F(PgWire, CommitReportsAQueuedWriteThatFails) {
    const auto q = [&](const char* sql) {
        c_.msg('Q', std::string(sql, std::strlen(sql) + 1));
        return c_.roundtrip();
    };
    (void)q("BEGIN");
    (void)q("fail first");
    (void)q("ddl never");
    auto r = q("COMMIT");                    // nothing applied: the engine's error
    ASSERT_EQ(PgClient::types(r), "EZ");
    EXPECT_EQ(PgClient::sqlstate(r[0]), "42601");
    EXPECT_EQ(ready_status(r), 'I');
    EXPECT_EQ(factory_.last->applied, "");
    (void)q("BEGIN");
    (void)q("ddl first");
    (void)q("fail second");
    (void)q("ddl never");
    r = q("COMMIT");                         // part-applied: named, never silent
    ASSERT_EQ(PgClient::types(r), "EZ");
    EXPECT_EQ(PgClient::sqlstate(r[0]), "0A000");
    EXPECT_NE(r[0].body.find("first 1 writes WERE applied"), std::string::npos);
    EXPECT_EQ(ready_status(r), 'I');
    EXPECT_EQ(factory_.last->applied, "ddl first;");
}

TEST_F(PgWire, ExtendedWritesQueueUntilCommit) {
    c_.parse("", "BEGIN");
    c_.bind("", "", {});
    c_.execute("", 0);
    c_.parse("", "ddl ext");
    c_.bind("", "", {});
    c_.execute("", 0);
    c_.sync();
    auto r = c_.roundtrip();
    ASSERT_EQ(PgClient::types(r), "12C12CZ");
    EXPECT_EQ(r[5].body, std::string("OK\0", 3));
    EXPECT_EQ(ready_status(r), 'T');
    EXPECT_EQ(factory_.last->applied, "");
    c_.parse("", "COMMIT");
    c_.bind("", "", {});
    c_.execute("", 0);
    c_.sync();
    r = c_.roundtrip();
    ASSERT_EQ(PgClient::types(r), "12CZ");
    EXPECT_EQ(ready_status(r), 'I');
    EXPECT_EQ(factory_.last->applied, "ddl ext;");
}

// pgJDBC with autocommit off and a fetch size: BEGIN rides in the same
// batch, rows come from a named portal across several Syncs.
TEST_F(PgWire, ExtendedBeginThenCursorFetchAcrossSyncs) {
    c_.parse("", "BEGIN");
    c_.bind("", "", {});
    c_.execute("");
    c_.parse("", "select rows");
    c_.bind("", "", {});
    c_.execute("");
    c_.sync();
    auto r = c_.roundtrip();
    ASSERT_EQ(PgClient::types(r), "12C12DCZ");
    EXPECT_EQ(r[2].body, std::string("BEGIN\0", 6));
    EXPECT_EQ(ready_status(r), 'T');

    c_.parse("", "select rows 5");
    c_.bind("C_1", "", {});
    c_.execute("C_1", 2);
    c_.sync();
    r = c_.roundtrip();
    ASSERT_EQ(PgClient::types(r), "12DDsZ");
    EXPECT_EQ(ready_status(r), 'T');
    c_.execute("C_1", 2);
    c_.sync();
    r = c_.roundtrip();
    ASSERT_EQ(PgClient::types(r), "DDsZ");
    EXPECT_EQ(PgClient::col0(r[1]), "4");
    c_.execute("C_1", 2);
    c_.sync();
    r = c_.roundtrip();
    ASSERT_EQ(PgClient::types(r), "DCZ");

    c_.parse("", "COMMIT");
    c_.bind("", "", {});
    c_.execute("");
    c_.sync();
    r = c_.roundtrip();
    ASSERT_EQ(PgClient::types(r), "12CZ");
    EXPECT_EQ(ready_status(r), 'I');
    c_.execute("C_1", 2);   // named portals close with the block
    c_.sync();
    r = c_.roundtrip();
    ASSERT_EQ(PgClient::types(r), "EZ");
    EXPECT_EQ(PgClient::sqlstate(r[0]), "34000");
}

TEST(PgWireCodec, CursorCommands) {
    pg::CursorCommand cc;
    pg::CodecError e;
    EXPECT_EQ(pg::classify_cursor_command("select 1", cc, e), pg::CursorVerb::None);
    ASSERT_EQ(pg::classify_cursor_command(
                  "DECLARE \"My\"\"C\" NO SCROLL CURSOR WITH HOLD FOR select rows 3;", cc, e),
              pg::CursorVerb::Declare);
    EXPECT_STREQ(cc.name, "My\"C");
    EXPECT_TRUE(cc.hold);
    EXPECT_EQ(cc.query, "select rows 3");
    ASSERT_EQ(pg::classify_cursor_command("declare C1 cursor without hold for values (1)", cc, e),
              pg::CursorVerb::Declare);
    EXPECT_STREQ(cc.name, "c1");
    EXPECT_FALSE(cc.hold);
    EXPECT_EQ(pg::classify_cursor_command("DECLARE c SCROLL CURSOR FOR select 1", cc, e),
              pg::CursorVerb::Refused);
    EXPECT_STREQ(e.sqlstate, "0A000");
    EXPECT_EQ(pg::classify_cursor_command("DECLARE c CURSOR FOR", cc, e), pg::CursorVerb::Refused);

    ASSERT_EQ(pg::classify_cursor_command("FETCH FORWARD 10 FROM \"c1\"", cc, e),
              pg::CursorVerb::Fetch);
    EXPECT_EQ(cc.count, 10u);
    EXPECT_STREQ(cc.name, "c1");
    ASSERT_EQ(pg::classify_cursor_command("fetch all in c1", cc, e), pg::CursorVerb::Fetch);
    EXPECT_TRUE(cc.all);
    ASSERT_EQ(pg::classify_cursor_command("FETCH c1", cc, e), pg::CursorVerb::Fetch);
    EXPECT_EQ(cc.count, 1u);
    ASSERT_EQ(pg::classify_cursor_command("FETCH NEXT FROM c1", cc, e), pg::CursorVerb::Fetch);
    EXPECT_EQ(cc.count, 1u);
    EXPECT_EQ(pg::classify_cursor_command("FETCH BACKWARD 1 FROM c1", cc, e),
              pg::CursorVerb::Refused);
    EXPECT_STREQ(e.sqlstate, "55000");
    EXPECT_EQ(pg::classify_cursor_command("FETCH -2 FROM c1", cc, e), pg::CursorVerb::Refused);
    EXPECT_STREQ(e.sqlstate, "55000");
    ASSERT_EQ(pg::classify_cursor_command("MOVE ABSOLUTE 4 FROM \"c1\"", cc, e),
              pg::CursorVerb::Move);
    EXPECT_TRUE(cc.absolute);
    EXPECT_EQ(cc.count, 4u);
    ASSERT_EQ(pg::classify_cursor_command("CLOSE ALL", cc, e), pg::CursorVerb::Close);
    EXPECT_TRUE(cc.all);
    ASSERT_EQ(pg::classify_cursor_command("CLOSE \"all\"", cc, e), pg::CursorVerb::Close);
    EXPECT_FALSE(cc.all);
    EXPECT_STREQ(cc.name, "all");
}

namespace {
std::string q(const std::string& sql) { return sql + std::string(1, '\0'); }
std::string tag(const Msg& m) { return m.body.substr(0, m.body.size() - 1); }
}  // namespace

// psql / psycopg text path: DECLARE, FETCH, MOVE, CLOSE over simple query.
TEST_F(PgWire, SimpleQueryCursorLifecycle) {
    c_.msg('Q', q("BEGIN"));
    (void)c_.roundtrip();
    c_.msg('Q', q("DECLARE c1 CURSOR FOR select rows 5"));
    auto r = c_.roundtrip();
    ASSERT_EQ(PgClient::types(r), "CZ");
    EXPECT_EQ(tag(r[0]), "DECLARE CURSOR");
    EXPECT_EQ(ready_status(r), 'T');
    c_.msg('Q', q("FETCH FORWARD 2 FROM c1"));
    r = c_.roundtrip();
    ASSERT_EQ(PgClient::types(r), "TDDCZ");
    EXPECT_EQ(PgClient::col0(r[1]), "1");
    EXPECT_EQ(PgClient::col0(r[2]), "2");
    EXPECT_EQ(tag(r[3]), "FETCH 2");
    c_.msg('Q', q("MOVE 1 IN c1"));
    r = c_.roundtrip();
    ASSERT_EQ(PgClient::types(r), "CZ");
    EXPECT_EQ(tag(r[0]), "MOVE 1");
    c_.msg('Q', q("FETCH ALL FROM \"c1\""));
    r = c_.roundtrip();
    ASSERT_EQ(PgClient::types(r), "TDDCZ");
    EXPECT_EQ(PgClient::col0(r[1]), "4");
    EXPECT_EQ(tag(r[3]), "FETCH 2");
    c_.msg('Q', q("FETCH c1"));
    r = c_.roundtrip();
    ASSERT_EQ(PgClient::types(r), "TCZ");
    EXPECT_EQ(tag(r[1]), "FETCH 0");
    EXPECT_EQ(factory_.last->executes, 1);   // the query ran once, at DECLARE
    c_.msg('Q', q("CLOSE c1"));
    r = c_.roundtrip();
    ASSERT_EQ(PgClient::types(r), "CZ");
    EXPECT_EQ(tag(r[0]), "CLOSE CURSOR");
    c_.msg('Q', q("FETCH c1"));
    r = c_.roundtrip();
    ASSERT_EQ(PgClient::types(r), "EZ");
    EXPECT_EQ(PgClient::sqlstate(r[0]), "34000");
    EXPECT_EQ(ready_status(r), 'E');
    c_.msg('Q', q("ROLLBACK"));
    r = c_.roundtrip();
    EXPECT_EQ(ready_status(r), 'I');
}

TEST_F(PgWire, CursorNeedsBlockOrHoldAndIsDisplacedByOtherQueries) {
    c_.msg('Q', q("DECLARE c1 CURSOR FOR select rows 3"));
    auto r = c_.roundtrip();
    ASSERT_EQ(PgClient::types(r), "EZ");
    EXPECT_EQ(PgClient::sqlstate(r[0]), "25P01");
    EXPECT_EQ(factory_.last->executes, 0);
    c_.msg('Q', q("DECLARE c1 CURSOR WITH HOLD FOR select rows 3"));
    r = c_.roundtrip();
    ASSERT_EQ(PgClient::types(r), "CZ");
    c_.msg('Q', q("BEGIN"));
    (void)c_.roundtrip();
    c_.msg('Q', q("COMMIT"));
    (void)c_.roundtrip();
    c_.msg('Q', q("FETCH 1 FROM c1"));   // WITH HOLD survives the block
    r = c_.roundtrip();
    ASSERT_EQ(PgClient::types(r), "TDCZ");
    c_.msg('Q', q("DECLARE c2 CURSOR WITH HOLD FOR select rows 3"));
    r = c_.roundtrip();
    ASSERT_EQ(PgClient::types(r), "EZ");   // the fixture's single named-portal slot
    EXPECT_EQ(PgClient::sqlstate(r[0]), "53000");
    c_.msg('Q', q("select 1"));
    (void)c_.roundtrip();
    c_.msg('Q', q("FETCH 1 FROM c1"));
    r = c_.roundtrip();
    ASSERT_EQ(PgClient::types(r), "EZ");
    EXPECT_EQ(PgClient::sqlstate(r[0]), "55000");
    c_.msg('Q', q("CLOSE ALL"));
    r = c_.roundtrip();
    ASSERT_EQ(PgClient::types(r), "CZ");
    c_.msg('Q', q("DECLARE c2 CURSOR WITH HOLD FOR ddl insert"));
    r = c_.roundtrip();
    ASSERT_EQ(PgClient::types(r), "EZ");
    EXPECT_EQ(PgClient::sqlstate(r[0]), "42601");
}

// psycopg ServerCursor: DECLARE over the extended protocol, Describe of the
// cursor's portal, then FETCH (binary results over the extended protocol).
TEST_F(PgWire, ExtendedDeclareDescribeFetch) {
    c_.msg('Q', q("BEGIN"));
    (void)c_.roundtrip();
    c_.parse("", "DECLARE \"c1\" CURSOR FOR select rows 5");
    c_.bind("", "", {});
    c_.describe('P', "");
    c_.execute("");
    c_.sync();
    auto r = c_.roundtrip();
    ASSERT_EQ(PgClient::types(r), "12nCZ");
    EXPECT_EQ(tag(r[3]), "DECLARE CURSOR");
    c_.describe('P', "c1");
    c_.sync();
    r = c_.roundtrip();
    ASSERT_EQ(PgClient::types(r), "TZ");
    c_.parse("", "FETCH FORWARD 2 FROM \"c1\"");
    c_.bind("", "", {}, 0, {1});
    c_.describe('P', "");
    c_.execute("");
    c_.sync();
    r = c_.roundtrip();
    ASSERT_EQ(PgClient::types(r), "12TDDCZ");
    ASSERT_EQ(r[4].body.size(), 2u + 4u + 8u);   // one binary int8
    EXPECT_EQ(static_cast<std::uint8_t>(r[4].body.back()), 2u);
    EXPECT_EQ(tag(r[5]), "FETCH 2");
    c_.parse("", "FETCH ALL FROM c1");
    c_.bind("", "", {});
    c_.execute("", 1);
    c_.execute("", 0);
    c_.sync();
    r = c_.roundtrip();
    ASSERT_EQ(PgClient::types(r), "12DsDDCZ");
    EXPECT_EQ(PgClient::col0(r[2]), "3");
    EXPECT_EQ(tag(r[6]), "FETCH 3");
    EXPECT_EQ(factory_.last->executes, 1);
    c_.msg('Q', q("COMMIT"));
    (void)c_.roundtrip();
    c_.msg('Q', q("FETCH c1"));   // a WITHOUT HOLD cursor ends with its block
    r = c_.roundtrip();
    ASSERT_EQ(PgClient::types(r), "EZ");
    EXPECT_EQ(PgClient::sqlstate(r[0]), "34000");
}

// ---------------------------------------------------------------------------
// G2CHK-1009: result width and bind parameters are budgets, not 256-wide grids.
// ---------------------------------------------------------------------------
namespace {

std::int16_t field_count(const Msg& m) {
    const auto* p = reinterpret_cast<const std::uint8_t*>(m.body.data());
    return static_cast<std::int16_t>((p[0] << 8) | p[1]);
}

std::string numbered_params(std::uint32_t n) {
    std::string sql = "select ";
    for (std::uint32_t k = 1; k <= n; ++k) {
        if (k > 1) sql += ",";
        sql += "$" + std::to_string(k);
    }
    return sql;
}

}  // namespace

TEST_F(PgWire, SimpleQueryReturnsPostgresWidthResult) {
    c_.msg('Q', std::string("cols 1664") + '\0');
    const auto r = c_.roundtrip();
    ASSERT_EQ(PgClient::types(r), "TDCZ");
    EXPECT_EQ(field_count(r[0]), 1664);
    EXPECT_EQ(field_count(r[1]), 1664);
}

TEST_F(PgWire, ExtendedDescribesAndExecutesWideResult) {
    c_.parse("", "cols 300");
    c_.bind("", "", {});
    c_.describe('P', "");
    c_.execute("");
    c_.sync();
    const auto r = c_.roundtrip();
    ASSERT_EQ(PgClient::types(r), "12TDCZ");
    EXPECT_EQ(field_count(r[2]), 300);
    EXPECT_EQ(field_count(r[3]), 300);
}

TEST_F(PgWire, BindsThousandsOfParameters) {
    constexpr std::uint32_t kN = 5000;
    c_.parse("", numbered_params(kN));
    c_.bind("", "", std::vector<std::string>(kN, "7"));
    c_.execute("");
    c_.sync();
    const auto r = c_.roundtrip();
    ASSERT_EQ(PgClient::types(r), "12DCZ");
    const std::string sql = PgClient::col0(r[2]);
    EXPECT_EQ(sql.rfind("select '7','7'", 0), 0u) << sql.substr(0, 64);
    std::size_t sevens = 0;
    for (std::size_t p = sql.find("'7'"); p != std::string::npos; p = sql.find("'7'", p + 3)) ++sevens;
    EXPECT_EQ(sevens, kN);
}

namespace {

// Lowers one boltapi limit for a test and restores it.
struct Budget {
    Budget(bolt::api::boltapi_limits_id id, std::uint64_t v)
        : i(static_cast<std::uint32_t>(id)) {
        bolt::LimitTable& t = bolt::api::boltapi_limits();
        was = bolt::limits_value(t, i);
        EXPECT_TRUE(bolt::limits_set(&t, i, v, nullptr, 0));
    }
    ~Budget() { (void)bolt::limits_set(&bolt::api::boltapi_limits(), i, was, nullptr, 0); }
    std::uint32_t i = 0;
    std::uint64_t was = 0;
};

bool names(const Msg& m, const char* knob) {
    return m.body.find(knob) != std::string::npos;
}

}  // namespace

TEST(PgWireLimits, DefaultsAreThePostgresLimits) {
    const bolt::LimitTable& t = bolt::api::boltapi_limits();
    const auto f = static_cast<std::uint32_t>(bolt::api::boltapi_limits_id::pgwire_max_fields);
    const auto p = static_cast<std::uint32_t>(bolt::api::boltapi_limits_id::pgwire_max_params);
    EXPECT_EQ(t.descs[f].def, 1664u);
    EXPECT_EQ(t.descs[p].def, 65535u);
    EXPECT_STREQ(t.descs[f].env, "BOLTAPI_PGWIRE_MAX_FIELDS");
    EXPECT_STREQ(t.descs[p].env, "BOLTAPI_PGWIRE_MAX_PARAMS");
}

TEST_F(PgWire, ResultPastFieldBudgetNamesTheKnob) {
    const Budget b(bolt::api::boltapi_limits_id::pgwire_max_fields, 8);
    c_.msg('Q', std::string("cols 8") + '\0');
    auto r = c_.roundtrip();
    ASSERT_EQ(PgClient::types(r), "TDCZ");
    c_.msg('Q', std::string("cols 9") + '\0');
    r = c_.roundtrip();
    ASSERT_EQ(PgClient::types(r), "EZ");
    EXPECT_EQ(PgClient::sqlstate(r[0]), "54000");
    EXPECT_TRUE(names(r[0], "pgwire_max_fields"));
    c_.parse("", "cols 9");
    c_.bind("", "", {});
    c_.execute("");
    c_.sync();
    r = c_.roundtrip();
    ASSERT_EQ(PgClient::types(r), "12EZ");
    EXPECT_EQ(PgClient::sqlstate(r[2]), "54000");
    EXPECT_TRUE(names(r[2], "pgwire_max_fields"));
}

TEST_F(PgWire, ParamsPastBudgetNameTheKnob) {
    const Budget b(bolt::api::boltapi_limits_id::pgwire_max_params, 4);
    c_.parse("", numbered_params(4));
    c_.bind("", "", {"1", "2", "3", "4"});
    c_.execute("");
    c_.sync();
    auto r = c_.roundtrip();
    ASSERT_EQ(PgClient::types(r), "12DCZ");
    c_.parse("", numbered_params(5));
    c_.sync();
    r = c_.roundtrip();
    ASSERT_EQ(PgClient::types(r), "EZ");
    EXPECT_EQ(PgClient::sqlstate(r[0]), "54000");
    EXPECT_TRUE(names(r[0], "pgwire_max_params"));
}

// ---------------------------------------------------------------------------
// Who signed in reaches the executor.
// ---------------------------------------------------------------------------
namespace {

struct UserId { std::uint32_t id; };

// User "u<N>" with password "p<N>"; the identity is N.
class UserAuth final : public pg::IAuthenticator {
public:
    bool requires_password() const noexcept override { return true; }
    bool authenticate(std::string_view user, std::string_view, std::string_view password,
                      bolt::api::proto::Identity* who) noexcept override {
        if (user.size() < 2 || password.size() < 2 || user.substr(1) != password.substr(1)) return false;
        who->set(UserId{static_cast<std::uint32_t>(std::atoi(std::string(user.substr(1)).c_str()))});
        return true;
    }
};

// One row, one column: the identity of whoever asks. Counts what it is told.
class WhoExecutor final : public pg::IQueryExecutor {
public:
    void signed_in(const bolt::api::proto::Identity& who) noexcept override {
        UserId u{0};
        name_ = who.get(&u) ? "u" + std::to_string(u.id) : "nobody";
        if (who.empty()) ++resets_;
    }
    bool execute(std::string_view, pg::FieldDesc* f, std::uint32_t, std::uint32_t& n, pg::QueryFailure&) noexcept override {
        f[0].name = "who";
        f[0].type_oid = pg::oid::kText;
        n = 1;
        cell_ = name_ + "/" + std::to_string(resets_);
        return true;
    }
    bool row(std::uint32_t i, std::string_view* v, bool* null, std::uint32_t) noexcept override {
        if (i != 0) return false;
        v[0] = cell_;
        null[0] = false;
        return true;
    }
    std::uint32_t row_count() const noexcept override { return 1; }
    void command_tag(char* out, std::size_t cap) const noexcept override { std::snprintf(out, cap, "SELECT 1"); }
private:
    std::string   name_ = "never told";
    std::string   cell_;
    std::uint32_t resets_ = 0;
};

class WhoFactory final : public pg::IExecutorFactory {
public:
    pg::IQueryExecutor* create() noexcept override { return new WhoExecutor(); }
    void destroy(pg::IQueryExecutor* e) noexcept override { delete e; }
};

}  // namespace

TEST(PgWireSignIn, IdentityReachesTheExecutorPerConnection) {
    WhoFactory factory;
    UserAuth auth;
    pg::Config cfg;
    cfg.port = 0;
    cfg.max_connections = 1;   // every connection shares one executor
    cfg.accept_poll_ms = 20;
    pg::Protocol proto(cfg, factory, &auth);
    ASSERT_FALSE(proto.start_background().is_err());
    std::uint32_t seed = 20261228;
    std::uint32_t opened = 0;
    for (int round = 0; round < 8; ++round) {
        seed = seed * 1103515245u + 12345u;
        const std::string id = std::to_string(1u + (seed >> 16) % 1000u);
        {
            PgClient bad;
            EXPECT_FALSE(bad.connect(proto.local_port(), "u" + id, "p" + id + "9"));
            ++opened;
        }
        PgClient c;
        ASSERT_TRUE(c.connect(proto.local_port(), "u" + id, "p" + id));
        ++opened;
        c.msg('Q', std::string("select who\0", 11));
        const auto r = c.roundtrip();
        ASSERT_EQ(PgClient::types(r), "TDCZ");
        // Told "nobody" once per connection, the refused ones included.
        EXPECT_EQ(PgClient::col0(r[1]), "u" + id + "/" + std::to_string(opened));
    }
    proto.stop();
}
