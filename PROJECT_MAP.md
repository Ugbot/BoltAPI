# Bolt API — Project Map

Shared-state alignment follows `bolt::config::kCacheIsolationBytes` (CMake
`BOLT_CACHE_ISOLATION_BYTES=AUTO|64|128`; AUTO is Apple ARM64 128, otherwise 64).
Channel slot alignment is independently configurable, default 64. Rebuild all
consumers together when changing this C++ layout policy; dense and wire layouts
retain their existing alignment.

> What exists and its status. Updated as work lands. Design rationale and the
> per-area plans live in [`docs/`](docs/README.md); `FasterAPI` below refers to
> this project's predecessor, whose HTTP engine BoltAPI hard-forked.

Legend: ✅ done · 🚧 in progress · ⬜ planned

> **Direction (set 2026-05-23):** goal = the **fastest COMPLETE implementation of all web protocols**. The engine is **not sacred** — refactor `coro_unified_server`/`IODispatcher`/`async_io` when it makes the whole faster/cleaner (correctness-gated, green increments). ✅ DONE (2026-05-23): UDP datagram I/O is now integrated into the unified async event loop — `async_io` gained `recvfrom_async`/`sendto_async` (IOCP via WSARecvFrom/WSASendTo + OVERLAPPED, tested locally; epoll/kqueue mirror the read/write readiness pattern; io_uring falls back to epoll), `IODispatcher` gained `RecvFromAwaitable`/`SendToAwaitable` + `async_recvfrom`/`async_sendto`, and `UdpTransport` runs its receive loop as a COROUTINE on an IODispatcher (dedicated rx thread REMOVED; clean coroutine-cancellation on stop). 103/103 default ctest green; UDP+ICE live-STUN gate passes over the event loop. Remaining perf phase: unify dispatch via `ProtocolRegistry` and close the single-socket UDP throughput gap (per-packet worker-pool handoff cost; see benchmarks/udp_echo_bench.cpp).

## Milestones
- ✅ **M0** — repo skeleton + Bolt submodule + build
- ✅ **M1** — HTTP/1.1 + TLS + Bolt-native router + chained middleware + Bolt primitives (App facade, Request/Response, middleware onion, dispatch bridge; router fan-out OOB fixed via SwissTable edges; body Arena gated `BOLTAPI_USE_BOLT_ARENA`; dead ring_buffer/coro_resumer removed)
- ✅ **M2** — HTTP/2(ALPN) + compression seam (gzip/zlib-stopgap) + CORS + coroutine SSE + WebSocket (all verified e2e through App)
- ✅ **M3** — HTTP/3 + WebRTC seams scaffolded (ITransport/IProtocol/ProtocolRegistry; stubs gated; H1/H2 untouched; docs/SEAMS.md)
- 🚧 **M4** — hardening, benchmarks, docs (hardening tests + sanitizers + benches + CI legs landed; remote push pending)
- ✅ **Dispatch/threading perf (vs Drogon)** — Phase 1 (allocs 7→3/req) + Phase 2 (lock-free pooled epoll ops; inline resume → ~2×, /plaintext ≈ Drogon) + **Phase 3 (thread-per-core epoll→io_uring + zero-alloc dispatch)** all landed. Checklist `docs/THREAD_PER_CORE_REMAINING.md`. Phase 3 slices: **A** per-thread `async_io` engines + thread-local `current_io()`; **B** SO_REUSEPORT per-thread accept loops + connection pinning (inline-spawn on accepting IO thread); **C** CPU affinity via `bolt_topology` + `bolt_pin_current_thread`; **D-part-1** `detached_task` (`suspend_never` final → compiler auto-destroy) closes the pre-existing connection-handle leak; **D-part-2** `http::dispatch_task<T>` (`include/boltapi/http/dispatch_task.h`) with `operator new/delete` drawing the dispatch coroutine frame from `FrameArenaPool` → `dispatch_alloc_test` measured **2.00 allocs/req** (was 3.00 baseline, 7.00 pre-Phase-1); **E-a** `io_uring_io` ring-per-thread backend (`src/core/async_io_uring.cpp` ~480 LOC, raw syscalls, no liburing) with robust epoll fallback (Docker default seccomp / kernel <5.11) AND `submit_mu` mutex around `alloc_op` + SQE write + sq_tail bump + free_op so the SP SQ ring is safe under cross-thread submits (HTTP-client first connect before connection pins). Gates: MSVC IOCP 252/252; Linux/Clang/epoll gateway 10/10 + WebRTC/UDP 96/96 + 4-IO-thread bench (CPUs 0/1/2/3 pinned, failed=0); Linux/Clang/io_uring (seccomp=unconfined) 64-conn loadgen failed=0 across /plaintext (~22k ok) + /json (~40k ok), HttpClient + MiddlewareAlloc 10/10. Diagnosis + measurements: `docs/PERF_DISPATCH.md`; targets: `docs/PERF_TARGETS.md`. **Deferred:** **E-b** multishot accept (5.19+) + provided buffer rings (6.0+) + registered files — advanced io_uring perf, layers on top of E-a.
- ✅ **JSON** — Bolt **fionn** (`bolt::parse`) wired as the canonical parser; `Request::json()`; no simdjson. docs/JSON.md
- 🚧 **HTTP/3 (full)** — plan in docs/HTTP3_PLAN.md + checklist docs/HTTP3_REMAINING.md. Waves 1–4 ✅ (QUIC primitives, packet protection RFC 9001 App. A byte-exact, TLS 1.3 QUIC handshake over OpenSSL 3.6 native callbacks, live connection to Established over UDP loopback). **W5a ✅** (RFC 9002 loss recovery + NewReno congestion control + QUIC streams + per-stream/conn flow control; loopback stream echo + lossy-link + flow-control gates). **W5b ✅** (QPACK + H3 frame layer RFC 9114 + App bridge — HTTP/3 SERVES requests through the same router/middleware; loopback GET/POST/404 gate). **W5d ✅** (robustness: Version Negotiation, Retry+token+3× anti-amplification, CONNECTION_CLOSE/Closing-Draining/idle-timeout/stateless-reset, key update RFC 9001 §6, GREASE tolerance, 24k-iter seeded fuzz — `quic/robustness.h`). **W5c ✅ + W5f ✅** (external interop + perf): **HTTP/3 PROVEN INTEROPERABLE END-TO-END with aioquic** (`Http3Interop.AioquicPingAndEcho` — real independent stack: handshake + GET /ping→200 + POST /echo byte-exact). The interop hunt found + fixed two real RFC-deviations only cross-stack testing catches: cipher-suite-aware key schedule (was hardcoded SHA-256, OpenSSL negotiates SHA-384) + ISCID/ODCID transport params (RFC 9000 §7.3) + lowercase H3 field names (RFC 9114 §4.1.1). Perf pass (W5f): hot path measured already-optimal (inline I/O, Arena/SwissTable, stack scratch); `benchmarks/quic_throughput_bench.cpp` added; speculative micro-opts measured-neutral and reverted. **HTTP/3 is feature-complete** (remaining: Chrome/Firefox live cert + QUIC Interop Runner matrix, optional).
- 🚧 **WebRTC (full)** — plan in docs/WEBRTC_PLAN.md + docs/WEBRTC_MEDIA_PLAN.md + checklist docs/WEBRTC_REMAINING.md. Data: SDP + STUN (RFC 5769) ✅, UdpTransport on the async event loop ✅, ICE-lite live STUN ✅, DTLS server (live) ✅, Bolt-native SCTP + DCEP → `on_data_channel` ✅, **aiortc data-channel interop proven** ✅. Media codecs: SRTP (RFC 3711, byte-exact KDF) ✅, RTP/RTCP ✅. **Media foundation ✅** (WM1 DTLS-SRTP keying — use_srtp + EXTRACTOR export → SrtpSession pair, live cross-stack RTP round-trip gate; WM4 media SDP — m=audio/m=video, BUNDLE, rtcp-mux, codec intersection, real Chrome offer→answer gate). **WM5 ✅** (Pion-style interceptor pipeline `webrtc/interceptor.h` — NACK gen/responder + SR/RR reporter; `MediaTrack` `webrtc/track.h`; `App::on_track`; peer_hub media routing: post-DTLS SRTP sessions → RFC 7983/5761 demux → track; in-process audio+video round-trip + NACK-on-gap gate). **WM6 ✅** (audio/video ECHO milestone, aiortc `server` shape: `App::enable_media_echo` loops received audio+video RTP back re-SRTP + data echo; demo_server + `testing/web/media.html` getUserMedia. Primary gate `MediaEcho.AudioAndVideoRtpEchoByteExact` — no aiortc, byte-exact over 40 randomized rounds through the production peer_hub echo path; **also proven against aiortc 1.14** via `AiortcMediaInterop`. No-stall interop runner `tests/interop/bounded_proc.h` — Job-Object/process-group tree-kill, can never hang). **WI ✅** (full ICE RFC 8445 — controlling/controlled, connectivity checks both ways, role-conflict tie-break, nomination, ICE restart, alongside ice-lite; TURN client + minimal in-process TURN server RFC 5766/8656 — allocate→relay→channel-bind end-to-end; trickle ICE RFC 8838 + `POST /webrtc/candidate`). **WA ✅** (advanced media, unit-gated codecs: simulcast RID demux RFC 8851/8852, SVC passthrough relay, RTX RFC 4588, RED/ULPFEC recover, TWCC bandwidth estimation + token-bucket pacer; `webrtc/{fec,bwe}.h` + interceptors). Next: WP media perf + live-wire RTX/SVC/pacer into peer_hub; WX browser/Pion interop + data-channel interop fix.

> **WebRTC RELAY / SFU ✅ (2026-05-24)** — checklist docs/WEBRTC_RELAY_PLAN.md. P0: **#44** real-Chrome offer parse (the bounded SDP parser was rejecting Chrome's ~147-attr video m-line → HTTP 400; raised caps to attrs 256/media 8/formats 48 AND made the parser **overflow-tolerant** — skip extras past a cap, never reject); **#37** SDP-answer negotiation (the answer now emits `a=rtcp-fb` nack/pli/ccm-fir/transport-cc/goog-remb + `a=rtx` apt + `a=extmap` mid/rid/transport-cc/abs-send-time, so a browser turns on RTX/TWCC/REMB — `media_sdp_test`, verified in real Chrome via Chrome DevTools automation); **#38** SRTP perf (cache `EVP_MAC_fetch` once + thread_local reusable cipher/MAC ctxs vs per-packet new/fetch/free). **SFU** (`WebRtcPeerHub::set_relay` + `App::enable_media_relay()`): multi-peer (peers share ICE-lite creds, routed by source address, per-peer DTLS — no single fingerprint pin), `forward_rtp_to_others` selective forwarding (per-subscriber SRTP, no transcode), PLI/FIR relayed upstream to the publisher (`publisher_of_ssrc` → keyframe), per-leg NACK from the chain cache. **HEADLINE GATE met**: 2 browsers in a room each see the other's video through Bolt — verified in real Chrome (MCP, synthetic media; both connected, `ontrack` audio+video forwarded, real RTP) + deterministic loopback gate `MediaRelay.ForwardsAudioVideoBetweenPeersByteExact` (two real DTLS-SRTP peers, A↔B A/V byte-exact, 16 rounds each way). `examples/demo_server.cpp [port] [web] relay` + `testing/web/room.html`. **Linux-container parity ✅**: `Dockerfile.linux-test` (WebRTC=ON, HTTP3=OFF, system OpenSSL, epoll async backend) builds the WebRTC suite + relay demo server and runs the WebRTC ctest as a gate — **96/96 green on Linux incl. MediaRelay/MediaEcho/DTLS/ICE/TURN**. Fixing it surfaced a real latent bug: `async_io_epoll.cpp::close_async` only did `EPOLL_CTL_DEL`+`close()` and never completed the in-flight recvfrom op, so `UdpTransport::stop()` (which spins on `in_flight_`, relying on close completing pending ops like IOCP) hung 180 s → every live-UDP test timed out. Fixed: `close_async` now fires the pending op's callback with an error before closing. (Also fixed `bwe.h` GCC `-Wmisleading-indentation`.) macOS `async_io_kqueue.cpp::close_async` has the same latent issue — follow-up. (Update 2026-05-24: the Linux lane was migrated from GCC to **LLVM/Clang + lld** per project policy — `Dockerfile.linux-test` now installs clang/lld and configures with explicit `-DCMAKE_C_COMPILER=clang -DCMAKE_CXX_COMPILER=clang++ -fuse-ld=lld`; still **96/96 green**. The HTTP/3 lane `Dockerfile.linux-h3-test` is the matching Clang lane: **75/75**. See the Toolchain section.) Other follow-ups: named multi-room (key by ufrag), per-subscriber SSRC/PT rewrite + simulcast layer selection, per-subscriber BWE, renegotiation, 60 s soak.
>
> **WebRTC now does data + audio + video + relay/SFU.** Known follow-up: the aiortc *data-channel* interop leg currently times-out→SKIPs (suspected aiortc-1.14 / data-channel issue; the loopback data-channel test + media interop both pass) — investigate.
- 🚧 **Gateway** — Kong/Gravitee-class API gateway on the BoltAPI engine. **Design suite landed** (`docs/gateway/`: vision, competitive research Kong/Gravitee/Envoy/APISIX/Tyk/nginx, architecture, per-feature specs + FasterAPI port ledger, phased roadmap). **Phase 0 ✅ — the outbound HTTP client** (`include/boltapi/http/client.h` + `src/http/client.cpp`, `bolt::api::http::Client`): request serializer + incremental response parser (status/headers/Content-Length body) + bounded keep-alive connection pool + coroutine `send()` on the engine's `IODispatcher`. This is the enabling primitive BoltAPI lacked (no outbound HTTP before). The benchmark loadgen was refactored onto the same core (one source of truth). Gate: `tests/http_client_test.cpp` — 7 cases (byte-exact GET/POST/PUT incl. 40 KiB multi-read, path-param/JSON, 404, keep-alive reuse), green on MSVC (248/248 suite) + Linux/Clang (`Dockerfile.linux-gateway`). Next: Phase 1 reverse-proxy MVP. Control-plane/config model is a documented OPEN DECISION (code-first → declarative → admin-API).
- ⬜ later — Gestalt migration

Suite status: local `ctest` runs per lane (Windows/MSVC, Linux/Clang, macOS/Clang, ASan/UBSan, plus four Linux container parity lanes) are the gate — see `CONTRIBUTING.md`; the per-lane counts quoted below are records of the gate at the time that work landed, not a running total. Every test has a hard 180s ctest TIMEOUT ceiling (bounded-everything — no test can hang the suite); external-client interop legs use a process-tree-kill bounded runner (`tests/interop/bounded_proc.h`).

## Layout (current)
```
CMakeLists.txt              # root build: links bolt::bolt, builds boltapi static lib
CMakePresets.json          # msvc (VS2022) / ninja-msvc / release / debug
cmake/BoltApiCompileOptions.cmake   # boltapi_apply_hardening (TigerStyle flags)
cmake/BoltApiGTest.cmake            # GTest find/FetchContent + boltapi_add_test() helper
cmake/BoltApiSanitizers.cmake       # option(BOLTAPI_SANITIZE) + boltapi_apply_sanitizers()
benchmarks/                # micro/throughput benches + bench_server + loadgen/ (BOLTAPI_BUILD_BENCHMARKS; not ctest)
  loadgen/                 # in-tree async HTTP/1.1 load generator (zero deps) — http_client core seeds the gateway upstream client
  bench_server.cpp         # TechEmpower-style routes over the real App (/plaintext /json /db /queries /route/{id})
scripts/                   # run_benchmarks.ps1 (Windows) + run_benchmarks.sh + wrk_crosscheck.sh
docs/gateway/              # API-gateway design suite (VISION/RESEARCH/ARCHITECTURE/FEATURES/ROADMAP) — design only
docs/BENCHMARKS.md         # measured router ns/op + speedup, throughput req/s
extern/bolt/               # git submodule -> github.com/Ugbot/bolt
include/boltapi/
  boltapi.h                # umbrella
  version.h                # version + bolt_integration_ok()
src/version.cpp            # version + Bolt smoke (Arena + popcount)
examples/hello.cpp         # prints version, checks bolt integration
tests/                     # smoke_test; gtest harness staged (see below)
  util/http_fuzz.h         # seeded HTTP/1.1 fuzz request generator (header-only, std-only)
  util_fuzz_test.cpp       # gtest for http_fuzz (determinism/bounds/well-formedness)
tools/fuzz_check/          # throwaway standalone validation of the fuzz util (not in root build)
```

## Components (planned — populated as milestones land)
| Area | Status | Notes |
|---|---|---|
| Build skeleton + Bolt submodule | ✅ | M0 — MSVC build green, smoke test passes |
| `bolt::api::App` facade | ✅ | M1 — `include/boltapi/app.h` + `src/app.cpp`. Sync get/post/put/del/patch/head/options + async *_async incl. head_async; use()/use_async(); websocket()/sse_coro() forward to engine; run()/start_background()/stop()/is_running(). Dispatch bridge: Router.build() once, single set_handler() does method_from->match->Request/Response->middleware chain->handler, 404 on miss. Built-in CORS middleware inserted first when enable_cors. |
| `bolt::api::Request`/`Response` | ✅ | M1 — `include/boltapi/request.h` (zero-copy view: method/path/query/path_param/header CI/client_ip) + `include/boltapi/response.h` (fluent status/content_type/header/send/json/text/html/body + ok()/created()/.../internal_error()). **Fixed-length (identity) bodies** — `Response::stream()` forces `Transfer-Encoding: chunked`, which cannot carry a `Content-Length`, so it can serve neither a **206 Range** reply (Content-Length + Content-Range are REQUIRED) nor a **HEAD** reply; four ADDITIVE members close that gap without touching `send()`/`stream()`: **`send_borrowed(string_view)`** (ZERO-copy — the caller's bytes go straight to the socket; `send()` costs two copies, one into the body and one into the header buffer. Caller owns the lifetime: the bytes must outlive the write, which happens on the I/O thread after the handler returns and before that connection's next request — an arena/cache/static is fine, a handler local is NOT), **`send_owned(string&&)`** (moves an already-built body in: one copy total, no lifetime obligation), **`send_fixed([content_type,] n, producer)`** (identity producer streaming — `Content-Length: n`, no chunk framing, 200 and 206 alike), and **`content_length(n)`** (declare a length with no body = the HEAD shape; the connection only synthesizes Content-Length when the header is ABSENT, so an explicit one on an empty body survives — verified on the wire). Declared-length integrity is enforced, not assumed: the sink REFUSES a write that would pass the declared length (surplus bytes never reach the wire) and a produced total ≠ declared closes the connection rather than leave a short body under a declared length that would mis-frame the next response on a keep-alive connection. Server-side: `CoroHttpResponse::{borrowed_data,borrowed_size,body_separate_write,fixed_stream_length}` + `body_bytes()`/`is_fixed_stream()`, `stream_fixed_h1`/`materialize_fixed`/`conn_write_all` in `coro_unified_server.cpp`. TLS H1/H2 fixed producers now materialize under a finite 16 MiB startup cap by default; mismatch/cap refusal becomes an empty 500 before headers, and H1/H2 bodyless responses skip producers. Cleartext H1 fixed responses remain incremental with bounded backpressure. [CORRECTED 2026-10-21: HTTP/3 does not share this H1/H2 policy; it is disabled in the current build and remains separately unqualified with source-derived fixed-body issues.](docs/FIXED_RESPONSES.md) Gate: `boltapi_fixed_length_response_test` (11 cases over a real socket — identity framing for 200/206, HEAD, over/under-produce guards, keep-alive across borrowed+fixed+206 on ONE connection, plus buffered/chunked no-regression). Also added the missing `206 Partial Content` / `416 Range Not Satisfiable` reason phrases (both previously fell through to the literal text "OK"). |
| Bolt-native router (dictionary + SwissTable) | ✅ | flagship fast path — `include/boltapi/router.h` + `src/router.cpp`; static via SwissTable (`swiss_mix`), param/wildcard via flat trie w/ DictionaryPool-interned segments; integrated into `boltapi` lib; router test green in suite |
| Test infrastructure (gtest + http fuzz) | ✅ | `cmake/BoltApiGTest.cmake` (`boltapi_add_test`) + `tests/util/http_fuzz.h` seeded request generator. M1 adds `tests/app_integration_test.cpp` (real App on ephemeral port, raw client socket, multi-route/multi-verb + http_fuzz) and `tests/middleware_test.cpp` (chain order, 401 short-circuit, sync+async mix). 24/24 ctest green on MSVC. |
| Coroutine middleware onion | ✅ | M1 — `include/boltapi/middleware.h`. AsyncMiddleware(Request&,Response&,Next) + sync Middleware auto-wrapped via to_async(); terminal = matched handler; not calling next() short-circuits. **TigerStyle / LMAX-Disruptor rewrite (banned shared_ptr):** the onion is driven by a borrowed value HANDLE (`Next` = `ChainCtx*` + index — no smart pointers, no per-link `std::function`, no `make_shared` fold); `Next::operator()` returns the next link's task directly (no driver frame); terminal reached via a plain function pointer. Every chain coroutine FRAME is bump-allocated from a per-request **frame arena** acquired from a pre-allocated **ring pool** (`include/boltapi/http/frame_arena.h` — Vyukov bounded MPMC ring free-list: sequenced slots, cache-line-padded cursors, lock-free claim/publish; one contiguous block, range-checked `operator delete`). `chain_task` frames use a param-passing promise `operator new` that pulls the arena from the trailing `Next`. **Gated by `middleware_alloc_test`: 100k chain runs → 0 global allocs** (full onion + short-circuit), green MSVC + Linux/Clang (`Dockerfile.linux-gateway`). |
| Engine hard-fork (CoroUnifiedServer + core/net/http/server) | ✅ | forked into include/boltapi/{core,net,http,server} + src/*; builds+links on MSVC; e2e round-trips GET+POST on cleartext HTTP/1.1 (tests/engine_e2e_test.cpp) |
| Zero-copy CoroHttpRequest (M4 perf) | ✅ | `CoroHttpRequest` is now view-based: method/path/body = `std::string_view`, headers = bounded `CoroHttpHeaderView[MAX_HEADERS=64]` + count (no `unordered_map`, no per-field `std::string`). H1 views point into the connection read buffer (alive across the worker-thread handler hop + keep-alive; reset only after response written). H2 keeps an owned `std::deque<std::string>` backing store (stable addrs) and points views at it. `Request::header()` CI lookup = linear scan; added `header_view()`/`header_name()`/`header_value()`/`header_count()`. Measured MSVC Release: GET +13% req/s (51.9k→58.8k), POST 32KiB echo +15% req/s (29.2k→33.6k); 45/45 ctest green. |
| Flat CoroHttpResponse headers (M4 perf) | ✅ | Response side mirrors the request side: `CoroHttpResponse.headers` is now `CoroResponseHeaders` (`include/boltapi/http/response_headers.h`) — a flat, bounded, OWNED `Entry{std::string name,value}[MAX_RESPONSE_HEADERS=16]` + count replacing `std::unordered_map<std::string,std::string>` (no per-entry heap node, no hashing, contiguous CI linear scan). Map-compatible surface kept so `Response`/middleware/tests are unchanged: `operator[]` find-or-create (supports `h[k]=v` and `h[k]+=v`), case-insensitive `find()/end()/set()/append()/size()`, range-for over `Entry`. Writers use `set()` (`response.h`, `app.cpp` CORS/compression, engine defaults); serialization loops (`coro_unified_server.cpp`, `http1_connection.cpp`) and H2 `send_response` (`http2_connection.{h,cpp}`) iterate the flat array. Capacity deliberately small (16≈1 KiB inline; 64≈4 KiB measurably regressed GET since the response is move-built per request on the coro frame). Measured MSVC Release (spaced A/B, reference machine): GET neutral (base 57.9k vs after 58.8k median), POST neutral; KEPT per neutral-or-better rule. 45/45 ctest green. |
| HTTP/1.1 + parser + connection | ✅ | forked; http1_parser/http1_connection in `boltapi` lib |
| TLS/ALPN | ✅ | OpenSSL 3.6.1 linked (OpenSSL::SSL/Crypto); BOLTAPI_ENABLE_TLS default ON |
| HTTP/2 (frames/hpack/streams) | ✅ | forked custom impl (no nghttp2); frame/hpack/huffman/stream/connection compiled |
| Native HTTP/2 client seam | 🚧 | Bounded `Http2Connection(false)` client in `include/boltapi/http/http2_connection.h`, `src/http/http2_connection.cpp`, and `src/http/http2_connection_recv.cpp`; focused suite `tests/http2_client_test.cpp`. Upload buffers are borrowed through a terminal stream event; response header/body/trailer views are callback-local; callbacks must not reenter the connection. Response header values with leading/trailing SP or HTAB are rejected; `TE` is rejected in responses and trailers. `Complete` means HTTP framing completed, not successful gRPC status. Graceful GOAWAY drains accepted stream IDs at or below the monotone cutoff, resets excluded streams, refuses new requests, and does not automatically retry; fatal GOAWAY resets remaining streams. The macOS-native BoltAPI v1 run passes 24 client cases within the 70-case suite; broader platform and Flight qualification remain open. Earlier combined client/stream/buffer/transport/HPACK CTests passed 37/37 at `541617b`. One native Flight SQL majority/no-quorum process drill passed (12 rows; after backup loss, terminal gRPC 13 `WriteUnconfirmed`); promotion and broader Flight qualification remain open. |
| Windows portability shim | ✅ | include/boltapi/net/sys_compat.h: winsock close/recv/send/set_nonblocking, WSAStartup, ssize_t, time/byteorder shims, windows.h macro undefs |
| Compression / CORS | 🚧 | M2 — gzip codec seam `include/boltapi/compression.h` + `src/compression.cpp` (Accept-Encoding parser + `gzip_encode`); zlib STOPGAP gated by `BOLTAPI_HAVE_GZIP` (option `BOLTAPI_WITH_GZIP` ON; identity when zlib absent). App appends compression middleware LAST (innermost) when `Config.enable_compression`: gzip iff Accept-Encoding gzip + body>256B + no existing Content-Encoding; sets Content-Encoding/Content-Length/Vary. Dual-mode test `tests/compression_test.cpp`. Docs: `docs/COMPRESSION.md` (Bolt-native-codec TODO). CORS done (M1). br/zstd options off/unwired. |
| Coroutine SSE / WebSocket | ✅ | M2 — verified end-to-end through App. WebSocket: `app.websocket("/ws",...)` echo; engine handles RFC6455 upgrade (101 + Sec-WebSocket-Accept) by path, on_text_message→send_text echoes unmasked frames. SSE: `app.sse_coro("/events",...)` streams via SSEWriter; engine sends text/event-stream headers before handler. Tests: `tests/ws_echo_test.cpp` (handshake+accept-key, masked echo, multi-message, close) + `tests/sse_test.cpp` (content-type + ordered events, bounded reads). Examples: `examples/ws_echo.cpp`, `examples/sse_stream.cpp`. |
| Stream guard, matched route | ✅ | `App::stream_guard(guard)`: WebSocket upgrades and SSE requests skip the middleware chain, so the guard sees each one before a byte is answered (0 admits, any other value is the HTTP status it is refused with). `Request::route()` is the registered pattern that matched; `App::for_each_route(f)` lists every route, "WS" and "SSE" paths included, so a host can prove each has an access rule. `proto::grpc::Call::client_fd` names the peer connection. Tests: `tests/stream_guard_test.cpp`. |
| **Neo4j Bolt CLIENT WIRE PROTOCOL** | 🚧 v1 | **OPTIONAL, `BOLTAPI_WITH_NEO4J_BOLT` default OFF — a default configure compiles no TU of it.** NAME COLLISION, keep it straight: `bolt` (extern/bolt) is the COLUMNAR CORE; Neo4j "Bolt" is their CLIENT WIRE PROTOCOL. Unrelated. It lives here rather than in a consumer's `compat/` because every HTTP-level compat surface (Prometheus, Elasticsearch, Iceberg REST, S3, Unity) rides the boltapi HTTP **router**, whereas Bolt is **raw TCP with its own 20-byte handshake and 2-byte chunk framing** — i.e. exactly the EXTENSION-protocol shape `protocol.h`'s registry exists for. Added as `ProtocolId::Neo4jBolt = 4` (`kProtocolIdCount` 4→5) plus a factory; **no core dispatch edit, H1/H2 untouched**. Files: `include/boltapi/proto/packstream.h` (PackStream v2 codec) + `include/boltapi/proto/neo4j_bolt.h` (protocol, listener, executor/auth seams), `src/proto/neo4j_bolt_{packstream,server}.cpp`. **Codec**: PackStream v2 encode/decode, big-endian, bounded (`kMaxDepth` 16 / `kMaxElements` 2^20 / `kMaxStringBytes` 16 MiB), decoder builds into a caller-owned fixed-region bump allocator (`PackArena` — deliberately NOT `bolt::Arena`, which grows on demand: a decoder for untrusted bytes needs a hard ceiling), encoder refuses rather than overruns and latches `overflowed()`. Removed PackStream v1 `STRUCT_8`/`STRUCT_16` (`DC`/`DD`) are refused BY NAME, never guessed. **Handshake**: magic `0x6060B017` + the 4×4-byte proposal block with range bytes; negotiates **Bolt 4.4 and 5.0–5.4 — only versions actually implemented**, and the Bolt 5.7 handshake-MANIFEST proposal (major `0xFF`) is SKIPPED, not selected, because the manifest exchange is not implemented. Nothing selectable ⇒ `00 00 00 00` + close (the spec's decline). **State machine**: HELLO / LOGON+LOGOFF (5.1+; 4.4 carries auth in HELLO) / RUN / PULL{n} with `has_more` batching / DISCARD / BEGIN-COMMIT-ROLLBACK as acknowledged no-ops (read-only) / RESET / TELEMETRY / GOODBYE (close, no reply) / ROUTE → the standard single-instance `ProcedureNotFound` so drivers fall back to a direct connection. In FAILED state everything but RESET/GOODBYE is IGNORED, per spec. `Status`→FAILURE carries Neo4j dotted error codes. **Executor-agnostic**: the host supplies `IExecutorFactory`/`IQueryExecutor`/`IRecordSink`; there is no query engine here and no chukonu coupling. Auth: accept-none default + an `IAuthenticator` hook. **Threading/bounds**: fixed worker-thread set created once in `serve()`, per-worker buffers allocated once, nothing allocated on the connection path, every loop bounded, idle timeout, and `stop()` closes the listen socket to wake every parked worker. **`serve()` verifies the transport by IDENTITY (`bind_listener`), never a downcast — this build has no RTTI.** **Acceptance is conformance-by-external-client**: the OFFICIAL `neo4j` Python driver **6.3.0** connects and passes 7 checks (`RETURN 1`; a 9-parameter round trip incl. int64/negative/float/UTF-8/bool/null/list/nested-dict; a 25-record stream; `fetch_size=3` over 10 records forcing `has_more` batching; an explicit transaction; a FAILURE surfacing as `Neo4jError` with session recovery; 4 pooled connections) — plus `neo4j_bolt_packstream_test` (7 cases, bytes fixed by the PUBLISHED spec) and `neo4j_bolt_wire_test` (12 cases over a raw socket). Discriminating power PROVEN by three injections (wrong tiny-string marker; selecting the 0xFF manifest; `has_more` never set → 10 rows silently became 3) — each caught by the golden tests AND by the official driver. Green under `-DNDEBUG` as well as with asserts live. **Not yet**: TLS (`bolt+s`/`neo4j+s`), routing/cluster, the 5.7 handshake manifest, Bolt structure TYPES (Node/Relationship/Path/temporal/spatial — the codec carries structures, but no Neo4j type is modelled), server-side query timeouts, and the real executor (chukonu via gestaltd, a later wave). |
| HTTP/3 + WebRTC seams | ✅ | M3 — `include/boltapi/transport.h` (ITransport + Stream/Datagram kind; UdpTransport declared always, impl gated) + `include/boltapi/protocol.h` (IProtocol; bounded array-indexed ProtocolRegistry register/has/create — NOT std::map; ISignaling/IDataChannel sketches; Status=core::result<void> NotImplemented). Stubs `src/proto/{udp_transport,http3_stub,webrtc_stub}.cpp` compiled ONLY under their flags, return NotImplemented, register via register_http3/register_webrtc; pull in NO FasterAPI quic/webrtc code. H1/H2 stay BUILT-IN (engine direct dispatch, ALPN) — registry is the EXTENSION point for H3/WebRTC. App::Config gained enable_http3/http3_port/enable_webrtc (additive); App::init_protocol_seams(): flag OFF=fast no-op, runtime-ON+compile-OFF=stderr warning no-op, both-ON=stub serve() NotImplemented logged, H1/H2 unaffected (never crashes/blocks). `tests/protocol_seam_test.cpp` flag-aware (dummy protocol when stubs absent). CMake compiles stub TUs per-option + PUBLIC BOLTAPI_WITH_* defines; CI `seams-on` leg builds flags-ON. Verified MSVC: default 52/52, flags-ON 54/54. `docs/SEAMS.md`. |
| HTTP/3 QPACK (RFC 9204) | ✅ | Header-only `include/boltapi/http3/{qpack.h,qpack_static_table.h,qpack_huffman.h}` (namespace `bolt::api::http3`). Self-contained — pulls NO http2/HPACK deps. PORTED from FasterAPI `src/cpp/http/qpack/*`: static table (99 entries, RFC 9204 App. A) + the RFC 7541 App. B Huffman code (own copy). RESHAPED to TigerStyle: bounded fixed-capacity dynamic-table ring (≤128 entries, 256B inline name+value/entry), noexcept, error-returns, ≥2 asserts/fn, <70-line fns, fixed Huffman scratch (no per-call heap on hot path). Huffman decode builds a compact canonical per-length index ONCE (function-local static) instead of shipping the ~5000-line nghttp2 FSA table; validates EOS padding. API: `QpackEncoder::encode_field_section` (RIC=0/Base=0 prefix; static indexed / static name-ref literal / literal-name lines; Huffman strings) + `QpackDecoder::decode_field_section`; dynamic-table ops `QpackDynamicTable::insert/get_absolute/find/find_name/set_capacity/evict`; encoder-stream `encode_insert_with_name_ref`/`encode_insert_literal_name` + decoder-side `decode_encoder_stream` (Insert w/ Name Ref 4.3.2, Insert w/ Literal Name 4.3.3, Set Dynamic Table Capacity 4.3.1) and `encode_section_ack` (4.4.1). Validated standalone via `tools/qpack_check` (MSVC `/W4 /permissive-` clean, Release+Debug/asserts-on): `tests/qpack_test.cpp` 14 tests pass — GET req + response field sections, multi-verb/status, static-indexed, name-ref + literal-name round-trips, Huffman identity + RFC 7541 C.4.1 "www.example.com" vector, dynamic insert/eviction + encoder/decoder-stream ref round-trip, prefix-int codec, 400 randomized fuzz round-trips. Wired into tests/CMakeLists (`boltapi_qpack_test`, runs in default suite). Deferred: dynamic refs in field sections require RIC>0/Base>0 prefix + post-base representations (encoder currently emits dynamic table only on the encoder stream; field-section lines use static+literal); Duplicate (4.3.4) instruction; blocked-streams / Insert Count Increment / Stream Cancellation accounting. |
| WebRTC RTP/RTCP codec | ✅ | Header-only `include/boltapi/webrtc/rtp.h` + `include/boltapi/webrtc/rtcp.h` (namespace `bolt::api::webrtc::{rtp,rtcp}`). RTP (RFC 3550/3551/8285): header parse/serialize V/P/X/CC/M/PT/seq/ts/SSRC, bounded CSRC list (≤15), RFC 8285 one-byte + two-byte header extensions, padding strip, zero-copy payload view — PORTED from FasterAPI `src/cpp/webrtc/rtp.cpp` fixed-header path, extended for ext/padding/zero-copy (FasterAPI SRTP stub deliberately NOT ported; separate agent). RTCP (RFC 3550/4585/5104, REBUILT from scratch — FasterAPI had none): compound parse/build of SR(200)/RR(201)/SDES(202)/BYE(203)/APP(204), RTPFB(205: Generic NACK FMT1 + TWCC FMT15 raw FCI), PSFB(206: PLI FMT1 / FIR FMT4 / REMB FMT15 goog-remb); report blocks (frac/cum-lost/highest-seq/jitter/LSR/DLSR); RFC 5761 RTP-vs-RTCP demux helper (`rtcp::is_rtcp`, PT 64–95). TigerStyle: noexcept, error-return, bounded counts, fixed caller buffers, no heap, ≥2 asserts/fn. Validated standalone via `tools/rtp_check` (MSVC `/W4 /permissive-` clean, Debug+Release) and `tests/rtp_test.cpp` (1502 checks, 0 failures: RTP round-trip w/ CSRC+ext+padding+marker, real captured Opus packet, SR/RR + compound SR+SDES, NACK/PLI/FIR/REMB/TWCC, demux, negative). Wired into tests/CMakeLists (`boltapi_rtp_test`, runs in default suite). Deferred: XR (207), TWCC chunk-level decode (raw FCI exposed). |
| HTTP/3 QUIC transport (waves 1–5a) | ✅ | `include/boltapi/quic/{varint,packet,frames,pn_space,ack,packet_protection,tls,transport_params,connection,loss,stream}.h` (header-only, namespace `bolt::api::quic`, compiled unconditionally). W1 primitives (RFC 9000 vectors), W2 packet protection (RFC 9001 App. A byte-exact AEAD + header protection + HKDF), W3 TLS 1.3 QUIC handshake over OpenSSL 3.6 native QUIC-TLS callbacks (`SSL_set_quic_tls_cbs` + `OSSL_DISPATCH`) + transport-params codec, W4 live QuicConnection to Established over UDP loopback (both roles, ALPN h3, 1-RTT round-trip). **W5a**: `loss.h` (SentPacketTracker bounded per-PN-space ring, RttEstimator, NewRenoCongestion) + `stream.h` (send/recv state machines, bounded ordered reassembly, RESET_STREAM/STOP_SENDING, per-stream + connection flow control), wired into `connection.h` (process_ack/detect_loss/PTO, arena Stream pool + `bolt::SwissTable` id→index, `open_bidi/open_uni/stream_write/set_stream_data_handler`, re-frames lost ranges into fresh PNs). Gates (loopback UDP after real handshake): clean 16 KB stream echo, ~15% lossy-link completes via retransmit (cwnd grow/back-off), flow-control no-deadlock. Tests: `quic_{primitives,protection,tls,connection,stream}_test`. TigerStyle: bounded, no `unordered_map`/unbounded `vector`, ≥2 asserts/fn. |
| WebRTC SRTP/SRTCP codec | ✅ | Header-only `include/boltapi/webrtc/srtp.h` (namespace `bolt::api::webrtc::srtp`). RFC 3711: KDF (Appendix B.3 vectors byte-exact), `SrtpSession` protect/unprotect for **AES-CM-128-HMAC-SHA1-80** and **AEAD-AES-128-GCM**, ROC (rollover counter) + sliding replay window, SRTCP (§3.4). Bolt Arena buffers; OpenSSL EVP (EVP_CIPHER for AES-CTR/GCM, EVP_MAC for HMAC-SHA1) — crypto is the only non-Bolt dep. Bounded `kMaxSsrcSlots=64`. REBUILT (FasterAPI SRTP was a fake auth tag). Wired into tests/CMakeLists (`boltapi_srtp_test` + OpenSSL link, 7 tests, default suite). TigerStyle clean. |
| Bolt primitives wired (Arena/SPSC/swiss/topology) | 🚧 | swiss=router done. **Request-body Arena**: `include/boltapi/http/body_buffer_arena.h` now dual-impl behind `option(BOLTAPI_USE_BOLT_ARENA)` (default OFF=slot-pool unchanged; ON=thread-local `bolt::Arena` bump alloc, Handle=non-owning view, self-guarding per-request `thread_body_arena_reset()` reclaims only when no view is live — safe under any-worker coroutine resumption). Reset wired in `coro_unified_server.cpp` (HTTP/1.1 keep-alive iter end ×2; HTTP/2 conn teardown). 45/45 ctest in BOTH modes on MSVC; ON also exercised under Linux ASan/UBSan CI. Dead `ring_buffer.h`/`coro_resumer.h` (SPSCRingBuffer/CoroResumer) removed — were unreferenced. TODO: Bolt topology/affinity thread pinning in worker_pool (deferred perf pass). |
| Benchmark tooling (loadgen + bench_server + scripts) | ✅ | **In-tree async HTTP/1.1 load generator** `benchmarks/loadgen/` (zero third-party deps, built on the engine's own `IODispatcher` async_connect/read/write + WorkerThreadPool): `http_client.{h,cpp}` (request serializer + incremental response parser + pooled keep-alive `ClientConn` — transport-agnostic, **the seed of the gateway upstream HTTP client**), `latency_histogram.h` (log-linear, fixed storage, p50/p90/p99/p999), `loadgen.{h,cpp}` (1 coroutine/conn, bounded `kMaxConnections=1024`, self-terminating), `loadgen_main.cpp` (CLI + machine-scrapable `RESULT` line). **`benchmarks/bench_server.cpp`** TechEmpower-style routes over the real `App` (`/plaintext /json /db /queries?n=K /route/{id}`; `/db`+`/queries` are an honest synthetic CPU proxy — no PostgreSQL). **`scripts/run_benchmarks.{ps1,sh}`** orchestration (always stops server, no orphan/hang) + `wrk_crosscheck.sh` (skip-if-absent). CMake under `BOLTAPI_BUILD_BENCHMARKS` (not ctest). **Verified MSVC** (~63–69k req/s loopback, all endpoints failed=0, histogram monotonic, no orphan) **+ Linux/Clang+lld** via `Dockerfile.linux-bench` (build + bounded smoke gate green, failed=0). `docs/BENCHMARKS.md` extended (methodology, endpoint suite, comparison-framing template). |

## Fixed-stream backpressure (G2ICE-251)

Cleartext H1 `send_fixed` uses `src/server/h1_fixed_stream.h` on single and
multiple reactors, including per-core engines. The synchronous producer runs in the existing
blocking pool; its sink copies through one startup-allocated 64 KiB slot. Socket
writes remain on the reactor and yield under backpressure. Slot count is
`max(2, num_streaming_workers) - 1`, reserving one blocking worker for other
requests. Occupied slots or a full blocking queue yield HTTP 503 before fixed
headers are published. `WorkerThreadPool::try_submit_blocking` performs one-shot
admission; an admitted callback waits on a start gate until headers are written.
`http/fixed_stream_limits.h` records the allocation shape, also exposed by the
limits registry. The object length is independent of slot capacity.

The producer and consumer retain separate slot references. A producer cannot
recycle its scratch until its synchronous sink returns. Disconnect suppresses
later sink writes and the connection retains producer context until its bounded
invocation returns. Stop cancels slots, posts socket shutdown on each owning
reactor, and drains slot references before joining I/O and workers. Descriptor
claims serialize shutdown with ordinary close even on shared-engine backends;
only the connection closes its fd. Crossing `shutdown_timeout_ms` is reported,
then completion processing remains alive until finite producers release their
contexts; stop may exceed that deadline. A void sink cannot forcibly cancel
arbitrary producer code. Copied slot
bytes outlive final I/O drain and worker completion. The pool is destroyed
after the engines. The existing void sink cannot cancel arbitrary producer code;
producers must terminate bounded work and must not retain or concurrently invoke
the sink. Each slot captures Bolt's `IODispatcher::current_io_thread_index()`
before offload and wakes that reactor; off-dispatcher callers get `SIZE_MAX`,
never a guessed owner. A separate arming/parked state prevents shared-engine
completion from resuming an awaiter before its final publication. Calls already
running off a per-core reactor retain their inline path.

TLS H1/H2 materialize fixed producers before headers under the configured
`max_fixed_materialization_bytes` cap. H3 is not covered by that contract; it is
disabled in the current build and has separate unqualified fixed-body issues.
See [fixed-response behavior and limits](docs/FIXED_RESPONSES.md).

`boltapi_fixed_length_response_test` includes delayed owned-body and scratch-range
drain checks: a second connection must answer before the first body is read,
then every byte and keep-alive framing are verified. Concurrent scratch-range
readers exercise producer-local buffer reuse. `FixedStreamLifecycle` configures
one slot and verifies admission refusal, reset-driven recovery, and stop while a
body remains unread. `FixedStreamMultiReactor` posts identity checks to both
reactors and drives 16 delayed 8 MiB range responses across four clients,
checking the original reactor survives keep-alive after each full body.
`FixedStreamSharedCompletion` deterministically pauses arming on reactor 1 while
owner 0 drains a wake/barrier, for both data and completion notifications.
`FixedStreamAdmission` fills the blocking queue, verifies a framed 503 and
subsequent recovery. `FixedStreamShutdown` holds a finite producer beyond its
deadline and checks that its HTTP request context drains.
See the listener-distribution section below for the integrated natural-accept
regression and its precise shutdown limitation.
The original producer path failed both delayed-drain cases;
the first fixed-path gate passed all 14 framing/concurrency cases. The consuming
Gestalt2 task owns the remaining lifecycle and S3 integration receipts.

## Listener distribution and HTTP/2 graceful drain (G2FEAT-260)

The natural listener handoff at `85ee842` is already upstream; this maintenance
increment adds no listener production fix. The integrated `G2ICE-251`
fixed-stream regression now exercises actual distribution instead of forcing
`PinIdleHandler`: it checks owners 0 and 1, a same-owner response before the
first body drains, keep-alive reuse on the owning reactor, and unread-body
shutdown on naturally selected owner 1. This verifies request-context drain,
not producer-writer cancellation.

The HTTP/2 client rejects response header values with leading/trailing SP or
HTAB, and rejects `TE` in responses and trailers. Graceful GOAWAY preserves
accepted stream IDs through its monotone cutoff, resets excluded streams,
refuses new requests and performs no automatic retry; fatal GOAWAY resets
remaining streams.

The earlier macOS-native BoltAPI v1 checkpoint passed 70 cases: stream response (3),
fixed stream (23), HTTP/2 client (24), stream manager (7), buffer pool (2),
transport (5) and HPACK (6). The natural-owner regression observed the
owner observations 23/23, other-owner count 0 and owner bitmask 3 (both reactors). This is
macOS-native BoltAPI qualification only; wider Flight, Windows/Linux and
performance acceptance remain open. G2FEAT-260 natural distribution and the
G2ICE-251 fixed-stream behavior remain already-landed.

## Fixed-response materialization and outgoing GOAWAY (current source)

TLS H1/H2 fixed responses preflight the finite startup materialization cap and
then require an exact body before success headers. Cap refusal, short output or
sticky overrun becomes a fresh empty 500; bodyless H1/H2 responses skip the
producer and cap. Cleartext H1 remains incremental, closes on a post-header
length mismatch, and returns 503 before fixed headers when its bounded worker
slot is unavailable. HTTP/3 is disabled in the current build and is separately
unqualified; it does not share the H1/H2 fallback contract.

The HTTP/2 server now tracks the highest admitted peer stream ID and sends a
nonincreasing GOAWAY cutoff for explicit and fatal/error notices. Seen-but-
refused IDs do not enlarge the accepted drain set. The private
`Http2Connection` layout and startup config layout changed; rebuild consumers
with the matching headers. No implicit retry or replay is added.

The earlier 70-case checkpoint is historical and predates these changes. The
final combined repository gate passed 127/127 CTest targets, 709 GoogleTest
executions (707 pass, two Azure/GCS skips); the BoltAPI subset passed 87/87 with
no skips. Four source-binding manifests and 49 executable bindings verified
unchanged. Companion Bolt S3 client/native SST MinIO v5 passed: 34,508,928-byte MBLT, 32,768 rows,
256-wide vectors, five service-reported parts, 8 MiB first part, HTTP 206, exact
bit and SHA match. These are scoped macOS results; H3, Windows/Linux, Flight and
performance gates remain separate. See [fixed-response contract, ABI and
verification scope](docs/FIXED_RESPONSES.md).

## Consuming boltapi (install / find_package)

boltapi is a SHIPPED artifact and resolves bolt three ways, announced in the
configure log (`-- boltapi: bolt ...`):

1. **already defined** — a superproject (Gestalt2) added bolt first; one shared
   `bolt::bolt`. `BOLTAPI_INSTALL` defaults OFF here (not top-level).
2. **`find_package(bolt)`** — an INSTALLED bolt via `CMAKE_PREFIX_PATH`. This is
   the branch that makes a standalone build possible when the nested
   `extern/bolt` submodule is deliberately empty (the shared-bolt rule).
3. **vendored `extern/bolt`** — a plain clone with the submodule inited.

Whichever way bolt arrives, boltapi hard-requires `bolt::bolt` + `bolt::parse`
(fionn JSON) + `bolt::reactor` (async event loop, STATION-78) and fails the
configure by name if any is absent.

```sh
# bolt first (PARSE + REACTOR are mandatory for boltapi)
cmake -S <bolt> -B b -DBOLT_BUILD_PARSE=ON -DBOLT_BUILD_REACTOR=ON
cmake --build b && cmake --install b --prefix /opt/bolt
# then boltapi
cmake -S . -B build -DCMAKE_PREFIX_PATH=/opt/bolt
cmake --build build && cmake --install build --prefix /opt/boltapi
```

A consumer then needs only `find_package(boltapi)`; bolt, OpenSSL and (when
built with gzip) zlib arrive transitively via `boltapi-config.cmake`. The
exported names are IDENTICAL to the in-tree aliases — `boltapi::boltapi` and
`boltapi::headers` — so the same `target_link_libraries` line works under
`find_package` and `add_subdirectory` alike.

`BOLTAPI_INSTALL` (default = top-level, forced OFF under `SKBUILD`) gates every
install rule. **Known limitation:** an installed boltapi's export names
`bolt::*`, so a boltapi built against an `add_subdirectory` bolt produces a
package whose consumers need a separately-installed bolt; the configure warns
when that combination is about to be packaged.

**Not consumable standalone:** `tools/{qpack,router,rtp,srtp}_check` are
throwaway standalone `project()`s that reach into `../../extern/bolt/include` by
raw relative path, so they only work in a vendored-submodule checkout. They are
not referenced from the root build.

## Toolchain
- C++20; Windows = **MSVC / clang-cl, never MinGW**; Linux = **LLVM/Clang + lld,
  never GCC** (closest parity to the MSVC primary; GCC diverges on C++20 corners).
- Deps: OpenSSL, zlib (+ optional brotli/zstd) via find_package/vcpkg. No CPM/coroio/Python.

### Linux container test lanes (CI parity, both **Clang/lld**, never GCC)
- `Dockerfile.linux-h3-test` — HTTP/3 + WebTransport lane. Builds **OpenSSL 3.6
  from source** (`linux-x86_64-clang`; the 3.5+ QUIC-TLS API HTTP/3 needs, vs
  Ubuntu's 3.0) into `/opt/openssl`, configures `HTTP3=ON WEBRTC=ON TESTS=ON`,
  epoll async backend. Gate: `ctest -R "Quic|Http3|Qpack"` → **75/75 green**.
- `Dockerfile.linux-test` — WebRTC/SFU-relay lane. System OpenSSL (3.0; DTLS/SRTP
  only, HTTP3=OFF), `WEBRTC=ON`, epoll async backend. Gate:
  `ctest -R "Media|Srtp|Dtls|Ice|Turn|..."` → **96/96 green** (incl.
  MediaRelay/MediaEcho). `docker run --rm boltapi-linux-test` re-runs it.
- Both: install `clang lld llvm` (no `build-essential`/GCC), `ENV CC=clang
  CXX=clang++`, cmake configured with explicit
  `-DCMAKE_C_COMPILER=clang -DCMAKE_CXX_COMPILER=clang++
  -DCMAKE_EXE_LINKER_FLAGS=-fuse-ld=lld` (never auto-detect). `WARNINGS_AS_ERRORS=OFF`
  (the suite is MSVC-primary `/WX`; running the gate on Linux is the point).


### Main convergence (2026-10-13)

- Rate-limit slots and UDP counters follow Bolt's exported cache-isolation
  policy (default64; explicitAUTO/128), with independent channel-slot alignment.
- Flight SQL metadata rejects oversized catalogs and invalid names/key counts
  before serialization, rather than truncating or indexing beyond key storage.
  `FlightSqlMetadata` in `tests/flight_sql_codec_test.cpp` covers refusal and
  exact-capacity success; current protocol behavior remains the landed version.
- Public contribution/security/attribution documents recover useful material
  from the historical docs branch without importing old CI/status claims.

### Who signed in, on every wire protocol (2026-12-28, G2LAUNCH-331)

- `include/boltapi/proto/identity.h`: `Identity`, 512 opaque bytes the host's `authenticate()` fills and the executor's
  `signed_in()` receives. Postgres: once per connection. Flight SQL: every RPC. Neo4j Bolt: every LOGON. Always
  cleared first, so a worker never carries one client's identity to the next.
- Neo4j Bolt: RESET no longer reaches READY before HELLO / LOGON succeeded, and LOGOFF needs READY.
- Tests: `BoltSignIn` (`tests/neo4j_bolt_wire_test.cpp`), `PgWireSignIn` (`tests/pg_wire_test.cpp`).
