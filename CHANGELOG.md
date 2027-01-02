## [0.0.10] - 2027-01-02

The gem behaves the same as 0.0.9. Only the way it is released has changed.

### Fixed
- The release workflow signs the gem again, so that it has an attestation on RubyGems. 0.0.8 and 0.0.9 were published without one, because the signing tool does not run with json 3. ([#56](https://github.com/unasuke/quic-ruby/pull/56))

## [0.0.9] - 2027-01-02

### Added
- A server accepts the post-quantum key exchange X25519MLKEM768, a hybrid of X25519 and ML-KEM-768, when OpenSSL is 3.5 or later and can run it. Existing servers need no code change. A client that offers it but sends a key share only for another key exchange is asked for one with a HelloRetryRequest, which costs a round trip. ([#50](https://github.com/unasuke/quic-ruby/pull/50))
- `QUIC::Settings#key_exchanges` chooses the key exchanges a client offers, in order of preference, from `:x25519mlkem768`, `:x25519`, `:secp256r1` and `:secp384r1`. The default, `nil`, offers all that can be used. A wrong value, or `:x25519mlkem768` where it cannot be used, raises `ArgumentError` from `Client.new`. ([#53](https://github.com/unasuke/quic-ruby/pull/53))

### Changed
- The gem is now tested on Ruby 4.1 too, besides 3.4 and 4.0. The gem itself needed no change for it. ([#44](https://github.com/unasuke/quic-ruby/pull/44))
- With the default settings, a client offers the post-quantum key exchange X25519MLKEM768 first when OpenSSL is 3.5 or later and can run it, and sends an X25519 key share along with it. Its first flight is then two datagrams instead of one: code that calls `#write_pkt` itself has to call it until it returns `nil`, as `#run` does. ([#53](https://github.com/unasuke/quic-ruby/pull/53))
- ngtcp2 is now built from 1.27.1 (was 1.26.0), and picotls from `599baf2`, the revision ngtcp2 1.27.1 is tested against. ([#54](https://github.com/unasuke/quic-ruby/pull/54))
- qlog files follow the current qlog drafts, as ngtcp2 1.27.1 writes them. The header record has `file_schema` and `serialization_format` instead of `qlog_format` and `qlog_version`, times are still in milliseconds but have a fractional part, and the `length` of a STREAM or CRYPTO frame is now under `raw`. ([#54](https://github.com/unasuke/quic-ruby/pull/54))

### Fixed
- A server no longer sends a HelloRetryRequest in QUIC v1 and the ServerHello after it in v2, which made the handshake time out for a client that offers both versions and needs the retry. ([#49](https://github.com/unasuke/quic-ruby/pull/49))

## [0.0.8] - 2026-12-02

### Added
- QUIC version 2 ([RFC 9369](https://www.rfc-editor.org/rfc/rfc9369)) and version negotiation ([RFC 9368](https://www.rfc-editor.org/rfc/rfc9368)). `QUIC::Settings` gains `version` (the version a client starts with, default `:v1`), `preferred_versions` and `available_versions` (both default `[:v2, :v1]`). A wrong value raises `ArgumentError` when a connection or an Endpoint is made. ([#32](https://github.com/unasuke/quic-ruby/pull/32))
- `#negotiated_version` of `QUIC::Connection::Client` and `Server` returns `:v1`, `:v2`, or `nil` before the version is settled. ([#32](https://github.com/unasuke/quic-ruby/pull/32))
- A client that receives Version Negotiation connects again, as the same `Client` object, with the first of its `preferred_versions` the server offered. `handshake_timeout` counts again from the reconnect, and with `qlog_dir` the client leaves a second qlog file. ([#32](https://github.com/unasuke/quic-ruby/pull/32))
- `QUIC::Error::VersionNegotiation`, raised when the server offers no version the client can use, or when ngtcp2 finds the version was forced down (before, `QUIC::Error::Unknown`). ([#32](https://github.com/unasuke/quic-ruby/pull/32))
- `#qlog_path` of `QUIC::Connection::Client` and `Server` returns the absolute path of the connection's qlog file, or `nil` without one, and `#flush_qlog` writes out the qlog records still buffered, so the file can be read while the connection runs. ([#33](https://github.com/unasuke/quic-ruby/pull/33))
- `#alpn_protocol` of `QUIC::Connection::Client` and `Server` returns the negotiated ALPN protocol (frozen, ASCII-8BIT), and `#cipher_suite` the cipher suite's IANA name such as `"TLS_AES_128_GCM_SHA256"` (frozen, US-ASCII). Both are `nil` until the handshake settles them. ([#37](https://github.com/unasuke/quic-ruby/pull/37))
- `QUIC::Settings#qlog_max_bytes` caps each qlog file, at 64 MiB by default, which now applies to every `qlog_dir` user; `nil` removes the limit. The record that would take a file past it is dropped with every one after it, and the file, ending with the last whole record, is closed while the connection goes on. A value other than `nil` or an Integer from 1 to 2**63 - 1 raises `ArgumentError` when a connection or an Endpoint is made. ([#38](https://github.com/unasuke/quic-ruby/pull/38))

### Changed
- With the default settings, a client offers v2 alongside v1, and a server moves a client that offers v2 to v2. A peer that knows only v1 stays on v1. ([#32](https://github.com/unasuke/quic-ruby/pull/32))
- A server accepts only a client starting with a version in its `preferred_versions` or `available_versions`. `QUIC::Endpoint` answers any other version with Version Negotiation, which now lists its `preferred_versions` (was v1 only), and `Connection::Server.accept` raises `QUIC::Error::Proto`. ([#32](https://github.com/unasuke/quic-ruby/pull/32))
- `#remote_address` of `QUIC::Connection::Client` and `Server` returns the peer of the connection's current path, so a connection `QUIC::Endpoint` made has one too (was `nil`), and it follows a client that migrates to a new address. Each call returns a new `Addrinfo`, which has no `==`: compare `#to_sockaddr`. It raises `QUIC::Error::InvalidState` when there is no connection behind the object. ([#37](https://github.com/unasuke/quic-ruby/pull/37))

### Fixed
- The methods of a `QUIC::Connection::Client` or `Server` made with `.allocate` raise `QUIC::Error::InvalidState` instead of crashing the process, and the `quic/ext.h` functions return `QUIC_EXT_ERR_INVALID_STATE` for it (`local_max_streams_bidi` returns 0). ([#32](https://github.com/unasuke/quic-ruby/pull/32))

## [0.0.7] - 2026-11-08

### Changed
- `QUIC::Stream#write` and `#write_nonblock` count the data queued on every stream of the connection against the connection's flow control window, not only their own stream's. ([#27](https://github.com/unasuke/quic-ruby/pull/27))
- `#close` of `QUIC::Connection::Client` and `Server` raises `ArgumentError` for an unknown keyword instead of ignoring it. ([#27](https://github.com/unasuke/quic-ruby/pull/27))
- The gem no longer declares a minimum Ruby version (was `>= 3.2.0`). It is tested on Ruby 3.4 and 4.0. ([#28](https://github.com/unasuke/quic-ruby/pull/28))

### Fixed
- `QUIC::Stream` no longer resends corrupted data when a packet is lost and `GC.compact` (or auto-compaction) runs before the retransmission. What the peer has yet to acknowledge is now kept outside the Ruby heap, and `ObjectSpace.memsize_of` of the stream includes it. A C stream handler (the http3 gem) was not affected. ([#26](https://github.com/unasuke/quic-ruby/pull/26))

## [0.0.6] - 2026-11-03

### Added
- `quic/ext.h` is ABI 1.1: a stream handler's new `recv_stop_sending` is called as soon as the peer's STOP_SENDING arrives, instead of the handler learning of it when the stream closes. Handlers built for ABI 1.0 keep working. ([#23](https://github.com/unasuke/quic-ruby/pull/23))

### Changed
- ngtcp2 is now built from 1.26.0 (was 1.25.0), and picotls from `a2d95de`, the revision ngtcp2 1.26.0 is tested against. ([#24](https://github.com/unasuke/quic-ruby/pull/24))

## [0.0.5] - 2026-10-24

### Fixed
- When the peer sends STOP_SENDING on a stream, what was queued on it but not yet sent is dropped, and `QUIC::Stream#write` and `#write_nonblock` raise `QUIC::Error::StreamClosed` carrying the STOP_SENDING's error code, a `#write` waiting for the peer's window included. Before, every `#write_pkt` after it raised `QUIC::Error::StreamClosed` while the stream had bytes left to send, and a waiting `#write` returned only at the idle timeout. ([#21](https://github.com/unasuke/quic-ruby/pull/21))
- `#write_pkt` no longer raises `QUIC::Error::StreamClosed` after `QUIC::Stream#reset` on a stream with bytes queued; those bytes are dropped. ([#21](https://github.com/unasuke/quic-ruby/pull/21))

## [0.0.4] - 2026-10-22

### Added
- `examples/echo_endpoint_demo.rb`, the echo server for `examples/echo_demo.rb` on a `QUIC::Endpoint`. It serves many clients at once from an I/O loop of its own, and writes qlog when `QUIC_ECHO_QLOG_DIR` is set. ([#18](https://github.com/unasuke/quic-ruby/pull/18))
- The README documents `QUIC::Endpoint`, `QUIC::TLSContext`, `Settings#qlog_dir` and `quic/ext.h`. Its Limitations no longer say that a server handles one connection per socket, and list instead the lack of Retry and address validation, and of client certificate authentication. ([#18](https://github.com/unasuke/quic-ruby/pull/18))

### Fixed
- A connection's qlog file is closed once the connection ends, instead of when the connection is garbage collected. ([#19](https://github.com/unasuke/quic-ruby/pull/19))

## [0.0.3] - 2026-10-13

### Added
- `QUIC::Connection::Server` serves a single connection per UDP socket. `Server.accept(sock:, certificate_path:, private_key_path:, transport_params: nil, settings: nil)` waits for the first datagram, connects the socket to its sender and returns a Server whose handshake `#run` completes; streams, `#accept_stream` and `#close` then work as on a Client. The certificate file is PEM, leaf first, and `settings` must name at least one ALPN protocol; `verify_mode`, `ca_file` and `ca_path` are ignored, since no client certificate is requested. A certificate or key that cannot be loaded or used, or an empty ALPN list, raises `ArgumentError`; a first datagram that cannot start a connection raises `QUIC::Error::Proto`. There is no Retry, address validation or Version Negotiation, and `Server.new` is private. ([#9](https://github.com/unasuke/quic-ruby/pull/9))
- `QUIC::Stream#closed?` returns true once both directions of the stream have finished and everything sent has been acknowledged. It stays false if the connection closes first. ([#9](https://github.com/unasuke/quic-ruby/pull/9))
- A C function table for other native extensions, declared in `quic/ext.h` (ABI 1.0). An extension looks up `quic_ext_get_api` with `rb_ext_resolve_symbol` (Ruby 3.3 or later) and registers a C stream handler on a connection; the handler then owns every stream of that connection, receiving stream data and handing out what to send as `#write_pkt` builds each packet. `QUIC::EXT_INCLUDE_DIR` tells an extconf.rb where the header is. quic.so now exports `quic_ext_get_api` besides `Init_quic`; ngtcp2 and picotls stay hidden. ([#12](https://github.com/unasuke/quic-ruby/pull/12))
- `QUIC::Error::InvalidState`, raised by `#open_bidi_stream`, `#open_uni_stream`, `#accept_stream` and `#accept_stream_nonblock` of a connection whose streams belong to a C stream handler. ([#12](https://github.com/unasuke/quic-ruby/pull/12))
- `QUIC::TLSContext.server(certificate_path:, private_key_path:, alpn:)` reads a server's certificate chain and private key once and keeps them with its ALPN protocols, for every connection made from it to share. A connection holds on to the context it started with. The checks and `ArgumentError` messages are those of `Server.accept`, which now builds one inside; `TLSContext.new` raises `TypeError`. ([#13](https://github.com/unasuke/quic-ruby/pull/13))
- `QUIC::Endpoint` serves many connections on one unconnected UDP socket, leaving the socket and the I/O loop to the caller. `Endpoint.new(local_address:, tls_context:, transport_params: nil, settings: nil, max_connections: 1024)`; `#read_pkt(packet, remote:, local: nil)` routes a datagram by its connection ID and returns the `Connection::Server` it went to, making one for a new client; `#write_pkt` returns `[packet, sockaddr]` pairs until nil; `#expiry` and `#handle_expiry` run every connection's timers; `#take_closed` hands out the connections that have finished; `#connections`, `#stop_accepting` and `#tls_context=` complete it. It answers an unsupported version with Version Negotiation, a packet for an unknown connection with a Stateless Reset (at most 100 in a burst, then one a second), and a new connection beyond `max_connections` or after `#stop_accepting` with CONNECTION_REFUSED. At most 1024 of these answers wait for `#write_pkt`; any beyond are dropped. A connection's own failure closes that connection alone and never raises from the Endpoint. Its connections have no socket: `#close` queues the CONNECTION_CLOSE for `#write_pkt`, and only non-blocking stream methods work. There is no Retry or address validation. ([#14](https://github.com/unasuke/quic-ruby/pull/14))
- `QUIC::Connection::Server#error` (and `Client#error`) tells why an Endpoint closed the connection: nil when the peer closed it, it timed out idle or `#close` was called, the exception itself when Ruby code in a callback raised, and otherwise a `QUIC::Error` made from ngtcp2's error code. It is always nil for a connection no Endpoint made. ([#14](https://github.com/unasuke/quic-ruby/pull/14))
- `QUIC::Settings#qlog_dir` (a String or Pathname, nil by default) makes every connection write its qlog to `<qlog_dir>/<its first source connection ID in hex>.sqlog`. `Client.new`, `Connection::Server.accept` and `Endpoint.new` raise `ArgumentError` unless it is a writable directory; a file that cannot be opened later, when a connection is made, only costs that connection its qlog. ([#15](https://github.com/unasuke/quic-ruby/pull/15))

### Changed
- The extension no longer uses the ngtcp2 functions and callbacks deprecated in 1.22.0 and 1.23.0, and calls their `*2` replacements instead. Behavior is unchanged. ([#8](https://github.com/unasuke/quic-ruby/pull/8))
- `#accept_stream_nonblock` now raises `QUIC::Error::WaitReadable` with "no peer-initiated stream available" (was "no server-initiated stream available"), as it serves `QUIC::Connection::Server` too. ([#9](https://github.com/unasuke/quic-ruby/pull/9))
- picotls's `lib/pembase64.c`, a PEM loader nothing uses, is no longer built at install time, so every picotls source compiled into the gem is MIT licensed. ([#10](https://github.com/unasuke/quic-ruby/pull/10))

### Fixed
- `QUIC::Stream#read` and `#read_nonblock` give the peer flow control credit back for what they hand to the application. Before, a connection stopped receiving once `initial_max_data` (1 MiB by default) had been used up. ([#11](https://github.com/unasuke/quic-ruby/pull/11))
- When a stream the peer opened closes, the peer may open another one. Before, it could open only `initial_max_streams_bidi` bidirectional streams over the whole connection. A stream that closes while it waits for `#accept_stream` is given back only once it has been accepted, so that the streams waiting there stay within that limit. ([#11](https://github.com/unasuke/quic-ruby/pull/11))
- An exception raised by Ruby code inside an ngtcp2 callback (for example a `FrozenError`) comes out of `#read_pkt`, `#write_pkt` or `#handle_expiry` instead of unwinding through ngtcp2. ([#11](https://github.com/unasuke/quic-ruby/pull/11))
- `QUIC::Stream#write` and `#write_nonblock` count the bytes already queued but not yet sent against the peer's window, and `#write_pkt` no longer raises `QUIC::Error::FlowControl` when that window is full; the data waits until the peer extends it. ([#11](https://github.com/unasuke/quic-ruby/pull/11))
- `#read_pkt`, `Client._open` and `Server._accept` raise `ArgumentError` for a sockaddr String other than an AF_INET or AF_INET6 sockaddr of that family's exact size, as `Addrinfo#to_sockaddr` makes. ngtcp2 copied an address of any length into room for a `sockaddr_in6`, so a longer String overran the heap. ([#14](https://github.com/unasuke/quic-ruby/pull/14))

## [0.0.2] - 2026-09-27

### Added
- Server certificates are now verified, by default against the system's trusted CAs. `QUIC::Settings` gains `verify_mode` (`:peer`, the default, or `:none`), `ca_file` and `ca_path`; setting either of the latter trusts only the certificates found there. The system store is loaded once per process, so `SSL_CERT_FILE` / `SSL_CERT_DIR` are honoured but later changes to them are not picked up. A rejected certificate raises `QUIC::Error::CertificateVerifyFailed`, which carries the X509 error as `#verify_result`. ([#3](https://github.com/unasuke/quic-ruby/pull/3))
- `QUIC::Error::CryptoError#tls_alert` holds the TLS alert this client sent when a handshake failed in `#read_pkt`. Alerts received from the peer are not recorded. ([#3](https://github.com/unasuke/quic-ruby/pull/3))
- `QUIC::Connection::Client#close(error_code: 0, reason: "")` sends an application CONNECTION_CLOSE (frame type 0x1d) over the bound socket and transitions ngtcp2 to the closing period. Pre-handshake calls are a best-effort no-op; a second `#close` after the closing/draining period is also a no-op.
- `QUIC::Connection::Client.new(address_family:)` accepts `:inet` / `:inet6` / `nil` to pin the resolved peer address family, and `QUIC::Connection::Client#remote_address` exposes the resolved `Addrinfo` so callers can line their connected socket's path up with ngtcp2's.
- `QUIC::Connection::Client#accept_stream(timeout: nil)` / `#accept_stream_nonblock` return peer-initiated (server) streams. `#accept_stream` blocks (driving the I/O loop) until a stream arrives, with `timeout: 0` returning immediately and a `Numeric` timeout returning `nil` after the deadline; `#accept_stream_nonblock` raises `QUIC::Error::WaitReadable` when none is queued.
- `QUIC::Stream#reset(error_code = 0)` aborts the send side with RESET_STREAM. Subsequent `#write` / `#write_nonblock` raise `QUIC::Error::StreamClosed`.
- `QUIC.library_versions` now includes a `:picotls` key holding the commit hash picotls was built from, since picotls has neither a version macro nor releases.

### Changed
- The top-level namespace is now `QUIC` instead of `Quic`, and every constant moves with it: `QUIC::Connection::Client`, `QUIC::Stream`, `QUIC::Settings`, `QUIC::TransportParams`, and `QUIC::Error` together with its subclasses. No `Quic` alias is left behind. The gem name and `require "quic"` are unchanged.
- The TLS 1.3 handshake is now performed by [picotls](https://github.com/h2o/picotls) instead of LibreSSL's libssl.
- LibreSSL is no longer vendored. ngtcp2 and picotls are downloaded and built at install time and linked statically, but the cryptographic primitives and X.509 handling now come from the host's OpenSSL (or LibreSSL), linked dynamically and located through `pkg-config` (`--with-openssl-dir=` overrides it). OpenSSL 1.1.1 or later is required, and installing now needs the OpenSSL development package. This shares one libcrypto with Ruby's `openssl` extension: two copies in one process interposed on each other's global symbols, which reported the wrong library version and could segfault depending on `require` order. `QUIC.library_versions[:openssl]` therefore reports the host library.
- ngtcp2 is now built from 1.25.0 (was 1.22.1), and picotls from `f07f1c8`, the revision ngtcp2 1.25.0 is tested against. ngtcp2 now requires a C11 compiler to build. ([#4](https://github.com/unasuke/quic-ruby/pull/4))
- quic.so exports only `Init_quic`. The symbols of the statically linked ngtcp2 and picotls are no longer visible to the rest of the process. ([#2](https://github.com/unasuke/quic-ruby/pull/2), by [@hanazuki](https://github.com/hanazuki))
- `QUIC::Connection::Client` is now GC.compact safe: the C-side struct's back-reference to the owning Ruby object is updated via a `dcompact` slot.
- The entries in this section were rewritten to state the difference from 0.0.1, rather than the succession of steps that got there. ([#5](https://github.com/unasuke/quic-ruby/pull/5))

### Fixed
- `QUIC::Stream#read` hung until the idle timeout instead of returning. Both branches of the blocking read waited on a predicate that could never become true once the peer had sent anything, so the read spun in the I/O loop until ngtcp2 gave up. A read that can be satisfied from the receive buffer now performs no I/O at all.

## [0.0.1] - 2026-05-28

- Initial release
