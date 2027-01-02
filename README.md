# quic-ruby

[![CI](https://github.com/unasuke/quic-ruby/actions/workflows/main.yml/badge.svg?branch=main)](https://github.com/unasuke/quic-ruby/actions/workflows/main.yml)
[![GitHub license](https://img.shields.io/github/license/unasuke/quic-ruby)](https://github.com/unasuke/quic-ruby/blob/main/LICENSE.txt)
[![Gem Version](https://badge.fury.io/rb/quic.svg)](https://rubygems.org/gems/quic)

`quic` is a thin Ruby binding around [ngtcp2](https://github.com/ngtcp2/ngtcp2) for the QUIC transport protocol. TLS 1.3 is handled by [picotls](https://github.com/h2o/picotls). ngtcp2 and picotls are vendored at install time via [`mini_portile2`](https://github.com/flavorjones/mini_portile) and linked statically; the cryptographic primitives and X.509 handling come from the host's OpenSSL (or LibreSSL), linked dynamically.

The gem is intentionally optimized for **synchronous I/O and `String`-based buffers**. It exposes ngtcp2 primitives (`#read_pkt` / `#write_pkt` / `#expiry` / `#handle_expiry`) and lets the caller own the I/O loop. If you need Fiber Scheduler / `IO::Buffer` / `async` ecosystem integration, see [`socketry/protocol-quic`](https://github.com/socketry/protocol-quic) instead.

This project is in early development; the public API is not yet stable.

## Installation

```ruby
gem "quic"
```

The gem is built from source at install time, so the host needs:

- OpenSSL 1.1.1 or later, **with its development package** (`libssl-dev`, `openssl-devel`, …). LibreSSL works too — see below.
- `autoconf`, `automake`, `libtool`, `pkg-config` and a C11 compiler, to build ngtcp2.
- either `patch` or `git`, to apply the picotls patch in `ext/quic/patches/` (`mini_portile2` uses `git apply` when `git` is available and falls back to `patch -p1`).

OpenSSL is located through `pkg-config`. If it lives somewhere `pkg-config` does not look, point at the prefix:

```console
$ gem install quic -- --with-openssl-dir=$(brew --prefix openssl@3)
```

Linking the host's libcrypto rather than bundling one is deliberate: the process then shares a single libcrypto with Ruby's own `openssl` extension. Two copies in one process interpose on each other's global symbols, which silently misroutes calls and can crash the VM.

**LibreSSL** is supported and exercised: `ext/quic/patches/picotls/` carries a patch that restores picotls's X25519 key exchange there, which upstream disables because LibreSSL lacks `EVP_PKEY_{get1,set1}_tls_encodedpoint()`. The patch is a no-op on OpenSSL, where X25519 is available anyway.

## Usage

```ruby
require "quic"
require "socket"

client = QUIC::Connection::Client.new(
  host: "cloudflare-quic.com", port: 443, address_family: :inet,
  settings: QUIC::Settings.default.with(alpn: ["h3"])
)
sock = UDPSocket.new(Socket::AF_INET)
sock.connect(client.remote_address.ip_address, client.remote_address.ip_port)
client.bind(sock).run # completes the handshake, verifying the certificate
client.handshake_completed? # => true
```

Pinning the address family and connecting the socket to `client.remote_address` keeps the socket and ngtcp2's connection path on the same peer address; resolving the host name twice could otherwise pick different DNS records.

More complete programs live in [`examples/`](examples/):

- [`handshake_demo.rb`](examples/handshake_demo.rb): prints the library versions and times a handshake, with a server and [key exchanges](#key-exchanges) of your choice.
- [`echo_demo.rb`](examples/echo_demo.rb): exchanges data on a stream with a local echo server.
- [`echo_server_demo.rb`](examples/echo_server_demo.rb): the echo server for `echo_demo.rb`, generating its own certificate.
- [`echo_endpoint_demo.rb`](examples/echo_endpoint_demo.rb): the same echo server on a `QUIC::Endpoint`, serving many clients at once from an I/O loop of its own, and writing qlog when `QUIC_ECHO_QLOG_DIR` is set.
- [`doq_demo.rb`](examples/doq_demo.rb): sends a DNS over QUIC query.
- [`io_loop_demo.rb`](examples/io_loop_demo.rb): sends the same query from an I/O loop the script owns, calling `#write_pkt` / `#read_pkt` / `#handle_expiry` itself.
- [`verify_demo.rb`](examples/verify_demo.rb): tries the certificate verification settings described below against a public server.

### Server

```ruby
require "quic"
require "socket"

sock = UDPSocket.new(Socket::AF_INET)
sock.bind("127.0.0.1", 4433)
server = QUIC::Connection::Server.accept(
  sock: sock, certificate_path: "server.pem", private_key_path: "server.key",
  settings: QUIC::Settings.default.with(alpn: ["perf"])
)
server.run # completes the handshake
stream = server.accept_stream
stream.write(stream.read, fin: true) # echo everything up to the client's FIN
begin
  server.pump_until { stream.closed? }
rescue QUIC::Error::Closed
  # the client closed the connection before the stream finished
end
```

`accept` connects the socket to the first client that sends to it and serves that one connection only; to serve many clients on one socket, use a `QUIC::Endpoint` (below). [`echo_server_demo.rb`](examples/echo_server_demo.rb) generates its own certificate, so it runs as is against `echo_demo.rb`.

### Many connections on one socket

`QUIC::Endpoint` serves many connections on one UDP socket. It routes each datagram to its connection by connection ID, makes a connection for each new client, and answers what no connection can: Version Negotiation, listing its `preferred_versions`, for a version its settings do not accept (see [QUIC versions](#quic-versions)), a Stateless Reset for a packet of a connection it does not know, and CONNECTION_REFUSED beyond `max_connections` (1024 by default) or after `#stop_accepting`. The socket and the I/O loop stay with you:

```ruby
require "quic"
require "socket"

tls = QUIC::TLSContext.server(
  certificate_path: "server.pem", private_key_path: "server.key", alpn: ["perf"]
)
sock = UDPSocket.new(Socket::AF_INET)
sock.bind("127.0.0.1", 4433) # the address it serves, not 0.0.0.0
endpoint = QUIC::Endpoint.new(local_address: sock.local_address, tls_context: tls)

loop do
  expiry = endpoint.expiry # CLOCK_MONOTONIC in nanoseconds, or nil
  now = Process.clock_gettime(Process::CLOCK_MONOTONIC, :nanosecond)
  if IO.select([sock], nil, nil, expiry && [expiry - now, 0].max / 1e9)
    data, sender = sock.recvmsg(65_535)
    endpoint.read_pkt(data, remote: sender.to_sockaddr) # the connection it went to
  end
  endpoint.handle_expiry

  endpoint.connections.each do |conn|
    # conn.accept_stream_nonblock, Stream#read_nonblock, Stream#write_nonblock
  end

  while (packet, to = endpoint.write_pkt)
    sock.send(packet, 0, to)
  end
  endpoint.take_closed.each { |conn| warn conn.error.inspect if conn.error }
end
```

The connections are `QUIC::Connection::Server`s without a socket of their own, so only their non-blocking methods work, and `#close` queues its CONNECTION_CLOSE for `Endpoint#write_pkt`. A connection's failure never raises from the Endpoint: it closes that connection alone, and the connection's `#error` tells why. The Endpoint's own answers wait for `#write_pkt` in a queue of at most 1024, and any beyond are dropped, so call it often under load. [`echo_endpoint_demo.rb`](examples/echo_endpoint_demo.rb) fills in the streams and runs against `echo_demo.rb`.

`QUIC::TLSContext.server` reads the certificate chain (PEM, leaf first) and the private key once, for every connection made from it to share. To put a renewed certificate in place, assign a new context: `endpoint.tls_context = QUIC::TLSContext.server(...)`. New connections use it, and existing ones keep the context they started with.

### Certificate verification

The server certificate is verified by default, against the system's trusted CAs.

Setting `ca_file` (a PEM bundle) or `ca_path` (a hashed certificate directory) trusts only the certificates found there:

```ruby
settings = QUIC::Settings.default.with(alpn: ["h3"], ca_file: "/path/to/ca.pem")
```

`verify_mode: :none` turns verification off, for example against a local test server with a self-signed certificate:

```ruby
settings = QUIC::Settings.default.with(alpn: ["perf"], verify_mode: :none)
```

### qlog

`qlog_dir` makes every connection write its [qlog](https://datatracker.ietf.org/doc/draft-ietf-quic-qlog-main-schema/) to `<qlog_dir>/<its first source connection ID in hex>.sqlog`:

```ruby
settings = QUIC::Settings.default.with(alpn: ["h3"], qlog_dir: "/tmp/qlog")
```

It applies to clients, `Connection::Server.accept` and every connection of an Endpoint. `Client.new`, `Server.accept` and `Endpoint.new` raise `ArgumentError` unless it is a writable directory. A file that cannot be opened later, when a connection is made (a symbolic link in its place included), only costs that connection its qlog. A connection's file is closed as soon as the connection ends, not when the connection is garbage collected. A client that connects again after Version Negotiation leaves two files: the first connection's, closed at the reconnect, and the new one's.

`Connection#qlog_path` tells where a connection's file is, for a client and a server (an Endpoint's connections included) alike:

```ruby
client.qlog_path # => "/tmp/qlog/3f1c9a0e5b7d2648.sqlog"
```

It is an absolute path: a relative `qlog_dir` is expanded against the current directory when the connection is made. It stays the same after the file is closed, and is nil without `qlog_dir` or when the file could not be opened. After a reconnect following Version Negotiation, it is the new file's path.

Records are written whole, never cut off in the middle, but they are buffered: up to 16 KiB of them reach the file only when the buffer fills up, when the connection ends or its qlog stops, or on `Connection#flush_qlog`. To read the qlog of a connection that is still going, flush it first, from the thread that drives the connection:

```ruby
client.flush_qlog
qlog = File.binread(client.qlog_path)
qlog = qlog[0, (qlog.rindex("\n") || -1) + 1] # whole records only
```

A file that another thread reads while the connection writes to it may end in the middle of a record, so a reader keeps what it read up to the last `"\n"` (none at all means no record yet). Read the file with `File.read` or the like, not `mmap`: a failed write can make the file shorter (see below).

`qlog_max_bytes` caps each qlog file, at 64 MiB by default (`nil` for no limit):

```ruby
settings = QUIC::Settings.default.with(alpn: ["h3"], qlog_dir: "/tmp/qlog", qlog_max_bytes: 16 * 1024 * 1024)
```

The record that would take a file past it is dropped with every one after it, and the file, which ends with the last whole record, is closed; the connection goes on without qlog. The limit counts each file on its own, so a client that connects again after Version Negotiation counts its second file from 0.

If a write fails (the disk is full, for example), that connection's qlog stops: its file ends with the last record written in full, and the connection goes on without qlog.

### From other native extensions

Another native extension can drive a connection's streams from C instead of through `QUIC::Stream`, as the [http3](https://github.com/unasuke/http3-ruby) gem does. `quic/ext.h` declares the function table (ABI 1.1; a stream handler built against ABI 1.0 keeps working), and `QUIC::EXT_INCLUDE_DIR` tells an `extconf.rb` where it is:

```ruby
require "mkmf"
require "quic/ext_include"

append_cppflags("-I#{QUIC::EXT_INCLUDE_DIR}")
```

At run time, look the table up once `quic` is loaded. `rb_ext_resolve_symbol` needs Ruby 3.3 or later:

```c
#include <quic/ext.h>

rb_require("quic");
quic_ext_get_api_fn get = (quic_ext_get_api_fn)rb_ext_resolve_symbol("quic/quic", "quic_ext_get_api");
const quic_ext_api *api = get ? get(QUIC_EXT_ABI_MAJOR) : NULL; /* NULL: a different ABI major */
```

A connection given a stream handler with `set_stream_handler` makes no `QUIC::Stream`: the handler receives every stream's data and hands out what to send as `#write_pkt` builds each packet, and `#open_bidi_stream`, `#accept_stream` and the like raise `QUIC::Error::InvalidState`. The comment at the top of [`ext.h`](ext/quic/include/quic/ext.h) states the rules on versions, exceptions and lifetimes.

### QUIC versions

Both QUIC version 1 ([RFC 9000](https://www.rfc-editor.org/rfc/rfc9000)) and version 2 ([RFC 9369](https://www.rfc-editor.org/rfc/rfc9369)) are supported, written `:v1` and `:v2`. With the default settings on both ends, a client starts with v1 and the server moves the connection to v2 during the handshake (compatible version negotiation, [RFC 9368](https://www.rfc-editor.org/rfc/rfc9368)). A peer that knows only v1 stays on v1.

Three settings choose the versions:

- `version` (default `:v1`): the version a client starts with. A server does not read it.
- `preferred_versions` (default `[:v2, :v1]`): the versions in order of preference. A server moves a client to the first of them the client can use, and lists them in its Version Negotiation packets.
- `available_versions` (default `[:v2, :v1]`): the versions announced in the `version_information` transport parameter.

```ruby
# Start with v2, and do not fall back to v1.
settings = QUIC::Settings.default.with(alpn: ["h3"], version: :v2, preferred_versions: [:v2], available_versions: [:v2])
```

A client's `version` has to be in both lists. A server accepts a client that starts with any version in either list: an Endpoint answers any other version with Version Negotiation, and `Connection::Server.accept` raises `QUIC::Error::Proto`. A wrong value in any of the three raises `ArgumentError` when a connection or an Endpoint is made.

When a server answers a client's first packet with Version Negotiation, the client connects again with the first of its `preferred_versions` that the server offered and that is also in its `available_versions`. It stays the same `Client` object, and `#run` goes on as if nothing had happened. `handshake_timeout` counts again from the reconnect, so the handshake can take up to the time until Version Negotiation arrived plus `handshake_timeout`. A client reconnects only once; a second Version Negotiation is ignored ([RFC 9368](https://www.rfc-editor.org/rfc/rfc9368) section 4).

`#negotiated_version` returns the version a connection settled on (`:v1` or `:v2`), or `nil` before it is settled. The connection fails with `QUIC::Error::VersionNegotiation` when the server offered no version the client can use (the message lists what it offered), or when ngtcp2 finds that the version was forced down to one the client should not have chosen.

### Key exchanges

A client offers X25519MLKEM768, a post-quantum hybrid of X25519 and ML-KEM-768, before X25519, secp256r1 and secp384r1. It needs OpenSSL 3.5 or later, both when the gem is built and when it runs; otherwise, as on LibreSSL, a client offers only the other three. `key_exchanges` lists the ones to offer, in order of preference:

```ruby
# Connect only with the post-quantum key exchange.
settings = QUIC::Settings.default.with(alpn: ["h3"], key_exchanges: [:x25519mlkem768])
```

- The names are `:x25519mlkem768`, `:x25519`, `:secp256r1` and `:secp384r1`. The default, `nil`, means all that can be used, in this order.
- `Client.new` raises `ArgumentError` for a wrong value, and for `:x25519mlkem768` where it cannot be used.
- The client sends a key share for the first one and, when that is X25519MLKEM768, for the first of the others too. A server that wants another one of the list asks for it, which costs a round trip.
- A server that supports none of them closes the connection, and the client raises `QUIC::Error::Closed`.

With X25519MLKEM768 the client's first message no longer fits in one datagram, and some servers answer late or drop the connection because of it. Leave it out for them: `key_exchanges: [:x25519, :secp256r1, :secp384r1]`.

A server does not read `key_exchanges`. It accepts all four, X25519MLKEM768 under the same condition, and the client's key shares decide which one a connection uses:

- The server takes the first key share it knows, so a client that sends X25519 before X25519MLKEM768 gets X25519.
- A client that offers X25519MLKEM768 but sends a key share only for one of the others is asked for an X25519MLKEM768 key share with a HelloRetryRequest, which costs a round trip.

## Limitations

- **No certificate revocation checking.** CRLs and OCSP are not consulted.
- **No session resumption or 0-RTT.**
- **No Retry or address validation.** An Endpoint makes a connection for any Initial packet without checking that its sender owns the source address, so Initial packets with forged addresses can fill `max_connections` for `handshake_timeout` (10 seconds by default) and keep real clients out meanwhile.
- **No client certificate authentication.** A server does not ask for a client certificate.
- **Cipher suites are fixed.** AES-128-GCM, AES-256-GCM and ChaCha20-Poly1305. They cannot be selected from Ruby. Nor can a server's key exchanges.

## Development

After checking out the repo, run `bin/setup` to install dependencies. Then run `bundle exec rake` to compile the C extension and run the tests + linter. You can also run `bin/console` for an interactive prompt.

To install this gem onto your local machine, run `bundle exec rake install`.

## Contributing

Bug reports and pull requests are welcome on GitHub at https://github.com/unasuke/quic-ruby. This project is intended to be a safe, welcoming space for collaboration, and contributors are expected to adhere to the [code of conduct](https://github.com/unasuke/quic-ruby/blob/main/CODE_OF_CONDUCT.md).

## License

The gem is available as open source under the terms of the [MIT License](https://opensource.org/licenses/MIT).

The gem ships no third-party binaries: [ngtcp2](https://github.com/ngtcp2/ngtcp2) (MIT, with an embedded PCG random number generator under Apache-2.0 OR MIT) and [picotls](https://github.com/h2o/picotls) (MIT) are downloaded and built on the installing machine, and libcrypto is the host's. Their license texts are in [LICENSE-DEPENDENCIES.txt](LICENSE-DEPENDENCIES.txt) for reference.

## Code of Conduct

Everyone interacting in the quic-ruby project's codebases, issue trackers, chat rooms and mailing lists is expected to follow the [code of conduct](https://github.com/unasuke/quic-ruby/blob/main/CODE_OF_CONDUCT.md).
