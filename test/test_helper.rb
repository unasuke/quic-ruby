# frozen_string_literal: true

$LOAD_PATH.unshift File.expand_path("../lib", __dir__)
require "quic"

require "minitest/autorun"
require "fileutils"
require "json"
require "openssl"
require "socket"
require "tmpdir"

# A Server in a thread and a Client in the main thread, talking over UDP on
# 127.0.0.1. Pumping both ends from one thread would deadlock. ALPN defaults
# to the including test class's ALPN constant.
module TestLoopback
  JOIN_TIMEOUT = 15

  def bind_server_socket
    sock = UDPSocket.new(Socket::AF_INET)
    sock.bind("127.0.0.1", 0)
    [sock, sock.addr[1]]
  end

  # Exceptions in the thread are collected by #finish_server rather than
  # reported when the thread dies.
  def start_server_thread
    Thread.new do
      Thread.current.report_on_exception = false
      yield
    end
  end

  # Wait for the server thread and return its value. Thread#join re-raises
  # whatever the thread raised.
  def finish_server(thread)
    flunk "server thread did not finish within #{JOIN_TIMEOUT} seconds" unless thread.join(JOIN_TIMEOUT)
    thread.value
  end

  # Cleanup after the sockets are closed. A server still blocked in
  # Server.accept (no datagram arrived) or in the I/O loop gets IOError from
  # the closed socket and ends. What it raised was either examined already
  # or is not the reason the test failed.
  def stop_server(thread)
    thread&.join(JOIN_TIMEOUT)
  rescue
    nil
  end

  # Accept the first client on server_sock. The handshake is left to the
  # caller, so that it can attach a stream handler before any stream exists.
  def accept_loopback_server(server_sock, creds, alpn: self.class::ALPN, transport_params: nil)
    QUIC::Connection::Server.accept(
      sock: server_sock,
      certificate_path: creds.certificate_path,
      private_key_path: creds.private_key_path,
      transport_params: transport_params,
      settings: QUIC::Settings.default.with(alpn: alpn)
    )
  end

  # A Client verifying the test CA, bound to a connected socket, with the
  # handshake done. settings go into its Settings as well.
  def connect_loopback_client(port, creds, alpn: self.class::ALPN, **settings)
    client = QUIC::Connection::Client.new(
      host: "127.0.0.1", port: port, address_family: :inet,
      settings: QUIC::Settings.default.with(alpn: alpn, ca_file: creds.ca_file, **settings)
    )
    sock = UDPSocket.new(Socket::AF_INET)
    sock.connect(client.remote_address.ip_address, client.remote_address.ip_port)
    client.bind(sock).run
    [client, sock]
  end

  # Stream#write waits until the whole payload fits in the peer's window,
  # which can be smaller than the payload, so write it piece by piece. FIN
  # goes with the last piece.
  def write_in_chunks(stream, data, chunk_size: 64 * 1024)
    offset = 0
    while offset < data.bytesize
      piece = data.byteslice(offset, chunk_size)
      offset += piece.bytesize
      stream.write(piece, fin: offset >= data.bytesize)
    end
  end
end

# A QUIC::Endpoint and any number of Clients, joined by datagrams handed over
# in memory instead of sockets, all in one thread. Each Client gets an
# address of its own, which is all the Endpoint tells them apart by. A test
# can drop what the Endpoint sends, and sees what each Client raised.
module TestEndpointNetwork
  def endpoint_network(tls_context, **endpoint_options)
    Network.new(
      QUIC::Endpoint.new(local_address: Network::SERVER_ADDRESS, tls_context: tls_context, **endpoint_options)
    )
  end

  # The server side of an echo over QUIC::Stream: send back whatever a
  # client stream carried, once it has ended. state carries the partial
  # reads from one call to the next.
  def echo_streams(endpoint, state)
    endpoint.connections.each do |conn|
      loop { state[conn.accept_stream_nonblock] = +"" }
    rescue QUIC::Error::WaitReadable
      next
    end
    state.each do |stream, received|
      next if received.frozen?

      loop { received << stream.read_nonblock(65_536) }
    rescue QUIC::Error::WaitReadable
      next
    rescue EOFError
      stream.write_nonblock(received, fin: true)
      received.freeze
    end
  end

  # All a stream carried, or nil until it has ended. buffer collects the
  # partial reads.
  def read_to_end(stream, buffer)
    loop { buffer << stream.read_nonblock(65_536) }
  rescue QUIC::Error::WaitReadable
    nil
  rescue EOFError
    buffer
  end

  class Network
    SERVER_ADDRESS = Addrinfo.udp("127.0.0.1", 4433)
    # Client.new makes 0.0.0.0:0 the local address of its path.
    CLIENT_LOCAL_SOCKADDR = Addrinfo.udp("0.0.0.0", 0).to_sockaddr
    TIMEOUT = 10

    # Stands in for the socket Client#close sends its CONNECTION_CLOSE
    # through, and hands that packet to the Endpoint instead.
    Relay = Struct.new(:endpoint, :remote) do
      def send(packet, _flags) = endpoint.read_pkt(packet, remote: remote)
    end

    attr_reader :endpoint
    # Called with each packet the Endpoint sends and the Client it is for;
    # true drops the packet.
    attr_accessor :drop

    def initialize(endpoint)
      @endpoint = endpoint
      @clients = {}
      @errors = {}
      @recorded = {}
      @next_port = 50_000
    end

    # A new Client of the Endpoint, verifying ca_file. settings go into the
    # Client's Settings as well (version, qlog_dir, ...). The handshake is
    # left to #run_until.
    def connect(alpn:, ca_file:, **settings)
      client = QUIC::Connection::Client.new(
        host: SERVER_ADDRESS.ip_address, port: SERVER_ADDRESS.ip_port,
        settings: QUIC::Settings.default.with(alpn: alpn, ca_file: ca_file, **settings)
      )
      @next_port += 1
      @clients[Addrinfo.udp("127.0.0.1", @next_port).to_sockaddr] = client
      client
    end

    # Keep every packet client and the Endpoint send each other from now on,
    # the dropped ones too, in the Hash returned: {"client" => packets,
    # "server" => packets}.
    def record(client)
      @recorded[client] = {"client" => [], "server" => []}
    end

    # The sockaddr the Endpoint knows client by.
    def address_of(client)
      @clients.key(client)
    end

    # Move client to a new address, as a NAT rebinding would: from now on
    # the Endpoint sees its packets come from there, and what the Endpoint
    # sends to the old address goes nowhere. The client's own path stays the
    # same. Returns the new sockaddr.
    def rebind(client)
      @clients.delete(address_of(client))
      @next_port += 1
      address = Addrinfo.udp("127.0.0.1", @next_port).to_sockaddr
      @clients[address] = client
      address
    end

    # What client raised from #read_pkt, #write_pkt or #handle_expiry. The
    # network stops driving a client once it has raised.
    def error_of(client)
      @errors[client]
    end

    # client#close, with its CONNECTION_CLOSE handed to the Endpoint. A
    # Client of the network has no socket to send it through.
    def close_client(client, **opts)
      client.bind(Relay.new(@endpoint, address_of(client))).close(**opts)
    end

    # Hand every waiting packet over once in each direction, then run the
    # timers that are due. Returns how many packets moved.
    def step
      moved = 0
      live_clients.each do |addr, client|
        guard(client) do
          while (pkt = client.write_pkt)
            moved += 1
            @recorded.dig(client, "client")&.push(pkt)
            @endpoint.read_pkt(pkt, remote: addr)
          end
        end
      end
      while (pkt, to = @endpoint.write_pkt)
        moved += 1
        client = @clients[to]
        @recorded.dig(client, "server")&.push(pkt)
        next if client.nil? || @errors.key?(client) || drop&.call(pkt, client)

        guard(client) do
          client.read_pkt(pkt, local_sockaddr: CLIENT_LOCAL_SOCKADDR, remote_sockaddr: SERVER_ADDRESS.to_sockaddr)
        end
      end
      run_timers
      moved
    end

    # #step until a step moves no packet, so that nothing is left in flight.
    # A timer that comes due later may still send something. Raises after
    # timeout seconds of packets moving.
    def settle(timeout: TIMEOUT)
      deadline = now + timeout * 1_000_000_000
      until step.zero?
        raise "packets still moving after #{timeout} seconds" if now > deadline
      end
    end

    # #step until the block returns true, sleeping until the next timer
    # whenever nothing moved.
    def run_until(timeout: TIMEOUT)
      deadline = now + timeout * 1_000_000_000
      until yield
        raise "timed out (client errors: #{@errors.values.inspect})" if now > deadline

        sleep(idle_wait) if step.zero?
      end
    end

    private

    def live_clients
      @clients.reject { |_, client| @errors.key?(client) }
    end

    def guard(client)
      yield
    rescue QUIC::Error => e
      @errors[client] = e
    end

    def run_timers
      t = now
      live_clients.each_value do |client|
        guard(client) { client.handle_expiry if (expiry = client.expiry) && expiry <= t }
      end
      @endpoint.handle_expiry if (expiry = @endpoint.expiry) && expiry <= t
    end

    # Until the next timer, but no more than 10 ms, so that the condition
    # given to #run_until is looked at often.
    def idle_wait
      timers = [@endpoint.expiry, *live_clients.values.map(&:expiry)].compact
      return 0.01 if timers.empty?

      ((timers.min - now) / 1e9).clamp(0.0, 0.01)
    end

    def now
      Process.clock_gettime(Process::CLOCK_MONOTONIC, :nanosecond)
    end
  end
end

module TestCertificates
  LoopbackCredentials = Data.define(:ca_file, :certificate_path, :private_key_path)

  # A test CA (EC P-256) and a server certificate it signed for localhost and
  # 127.0.0.1, with the server's private key: file paths as a
  # LoopbackCredentials. Generated once per test run, whichever test class
  # asks first, and removed when the run ends.
  def loopback_credentials
    TestCertificates.loopback_credentials
  end

  def self.loopback_credentials
    @loopback_credentials ||= generate_loopback_credentials
  end

  # A new set of LoopbackCredentials under a CA of its own, for a test that
  # needs a second certificate nothing else trusts.
  def self.generate_loopback_credentials(ca_common_name: "quic-ruby loopback test CA")
    now = Time.now
    ca_key = OpenSSL::PKey::EC.generate("prime256v1")
    ca_name = OpenSSL::X509::Name.parse("/CN=#{ca_common_name}")
    ca_cert = OpenSSL::X509::Certificate.new
    ca_cert.version = 2
    ca_cert.serial = 1
    ca_cert.subject = ca_name
    ca_cert.issuer = ca_name
    ca_cert.public_key = ca_key
    ca_cert.not_before = now - 60
    ca_cert.not_after = now + 86_400
    factory = OpenSSL::X509::ExtensionFactory.new(ca_cert, ca_cert)
    ca_cert.add_extension(factory.create_extension("basicConstraints", "CA:TRUE", true))
    ca_cert.add_extension(factory.create_extension("keyUsage", "keyCertSign,cRLSign", true))
    ca_cert.sign(ca_key, OpenSSL::Digest.new("SHA256"))

    server_key = OpenSSL::PKey::EC.generate("prime256v1")
    server_cert = OpenSSL::X509::Certificate.new
    server_cert.version = 2
    server_cert.serial = 2
    server_cert.subject = OpenSSL::X509::Name.parse("/CN=localhost")
    server_cert.issuer = ca_name
    server_cert.public_key = server_key
    server_cert.not_before = now - 60
    server_cert.not_after = now + 86_400
    factory = OpenSSL::X509::ExtensionFactory.new(ca_cert, server_cert)
    server_cert.add_extension(factory.create_extension("subjectAltName", "DNS:localhost,IP:127.0.0.1"))
    server_cert.add_extension(factory.create_extension("extendedKeyUsage", "serverAuth"))
    server_cert.sign(ca_key, OpenSSL::Digest.new("SHA256"))

    dir = Dir.mktmpdir("quic-ruby-loopback-")
    Minitest.after_run { FileUtils.remove_entry(dir) }
    credentials = LoopbackCredentials.new(
      ca_file: File.join(dir, "ca.pem"),
      certificate_path: File.join(dir, "server.pem"),
      private_key_path: File.join(dir, "server.key")
    )
    File.write(credentials.ca_file, ca_cert.to_pem)
    File.write(credentials.certificate_path, server_cert.to_pem)
    File.write(credentials.private_key_path, server_key.private_to_pem)
    credentials
  end

  # A throwaway self-signed CA (EC P-256, valid for one day) that no real
  # server chains to. Returns the certificate as PEM.
  def self_signed_ca_pem(common_name: "quic-ruby test CA")
    key = OpenSSL::PKey::EC.generate("prime256v1")
    name = OpenSSL::X509::Name.parse("/CN=#{common_name}")
    cert = OpenSSL::X509::Certificate.new
    cert.version = 2
    cert.serial = 1
    cert.subject = name
    cert.issuer = name
    cert.public_key = key
    cert.not_before = Time.now - 60
    cert.not_after = Time.now + 86_400
    factory = OpenSSL::X509::ExtensionFactory.new(cert, cert)
    cert.add_extension(factory.create_extension("basicConstraints", "CA:TRUE", true))
    cert.add_extension(factory.create_extension("keyUsage", "keyCertSign,cRLSign", true))
    cert.sign(key, OpenSSL::Digest.new("SHA256"))
    cert.to_pem
  end

  # Writes #self_signed_ca_pem into dir and returns the file path.
  def write_ca_file(dir)
    File.join(dir, "ca.pem").tap { |path| File.write(path, self_signed_ca_pem) }
  end
end

# Needs TestCertificates.
module TestPostQuantum
  # Skip the test unless libcrypto can run X25519MLKEM768.
  def require_x25519mlkem768
    creds = loopback_credentials
    key_exchanges = QUIC::TLSContext.server(
      certificate_path: creds.certificate_path, private_key_path: creds.private_key_path, alpn: ["h3"]
    ).send(:_key_exchanges)
    return if key_exchanges.include?("X25519MLKEM768")

    skip_without_pq "the server accepts only #{key_exchanges.join(", ")} (#{OpenSSL::OPENSSL_LIBRARY_VERSION})"
  end

  # CI sets QUIC_TEST_REQUIRE_PQ=1, so that a change of its OpenSSL does not
  # turn the X25519MLKEM768 tests off unnoticed.
  def skip_without_pq(reason)
    flunk "QUIC_TEST_REQUIRE_PQ is set, but #{reason}" if ENV["QUIC_TEST_REQUIRE_PQ"] == "1"
    skip reason
  end
end

# Whether a connection's qlog file was closed when the connection ended,
# rather than left open for GC.
module TestQlog
  # Run the block with GC off, so that GC cannot close a qlog file by
  # collecting its connection.
  def without_gc
    disabled = GC.disable
    yield
  ensure
    GC.enable unless disabled
  end

  # The qlog file at path holds whole JSON-SEQ records and nothing else: it
  # starts with RS (0x1e) and ends with "\n", every record ends with "\n"
  # and parses as JSON, and the first is the qlog header. Returns the parsed
  # records.
  def assert_qlog_records(path)
    qlog = File.binread(path)
    refute_empty qlog, "#{path} is empty"
    assert qlog.start_with?("\x1e"), "#{path} starts with a record"
    assert qlog.end_with?("\n"), "#{path} ends with a whole record"
    # split leaves an empty String before the first RS.
    records = qlog.split("\x1e").drop(1)
    records.each_with_index do |record, i|
      assert record.end_with?("\n"), "record #{i} of #{path} ends with \"\\n\""
    end
    parsed = records.map { |record| JSON.parse(record) }
    assert_equal "application/qlog+json-seq", parsed.first["serialization_format"]
    parsed
  end

  # The qlog file at path has been closed: it ends with a whole record and,
  # unless connection_close is false, holds the CONNECTION_CLOSE, which an
  # unwritten qlog buffer would still keep back. Where /proc/self/fd
  # exists, no descriptor of this process may refer to it either.
  def assert_qlog_closed(path, connection_close: true)
    qlog = File.binread(path)
    assert qlog.end_with?("\n"), "#{path} ends with a whole record"
    if connection_close
      assert qlog.include?(%("frame_type":"connection_close")), "#{path} holds the CONNECTION_CLOSE"
    end
    return unless File.directory?("/proc/self/fd")

    open_paths = Dir.children("/proc/self/fd").filter_map do |fd|
      File.readlink(File.join("/proc/self/fd", fd))
    rescue SystemCallError
      nil # the descriptor Dir.children itself had open
    end
    refute_includes open_paths, File.realpath(path), "no descriptor refers to #{path}"
  end
end

# What the Initial packets of a handshake carry, read from outside.
module TestInitialPackets
  # The ClientHellos in packets, or the ServerHello and a HelloRetryRequest
  # before it: everything the client or the server (sender) has sent so far,
  # in any order. initial is the client's first packet.
  def hellos(packets, initial:, sender:)
    stream = "".b
    frames = packets.select { |packet| InitialPacket.initial?(packet) }.flat_map do |packet|
      InitialPacket.new(packet, client_dcid: client_dcid(initial), sender: sender).crypto_frames
    end
    frames.sort_by(&:first).each do |position, data|
      raise "CRYPTO data is missing at #{stream.bytesize}" if position > stream.bytesize

      stream[position, data.bytesize] = data
    end
    Hello.split(stream)
  end

  # The Destination Connection ID the keys of every Initial come from.
  def client_dcid(initial)
    initial.byteslice(6, initial.getbyte(5))
  end

  # What a ClientHello, a ServerHello or a HelloRetryRequest (RFC 8446 section
  # 4.1) says about the key exchange.
  class Hello
    CLIENT_HELLO = 1
    HELLO_RETRY_REQUEST_RANDOM = OpenSSL::Digest.digest("SHA256", "HelloRetryRequest")
    SUPPORTED_GROUPS = 10
    KEY_SHARE = 51
    GROUPS = {0x11ec => :x25519mlkem768, 0x001d => :x25519, 0x0017 => :secp256r1, 0x0018 => :secp384r1}.freeze

    def self.split(stream)
      hellos = []
      until stream.empty?
        length = 4 + (stream.unpack1("N") & 0xffffff)
        raise "a TLS message is cut off" if stream.bytesize < length

        hellos << new(stream.byteslice(0, length))
        stream = stream.byteslice(length..)
      end
      hellos
    end

    # {type => data}
    attr_reader :extensions

    def initialize(message)
      @client = message.getbyte(0) == CLIENT_HELLO
      @random = message.byteslice(6, 32)
      offset = 38
      offset += 1 + message.getbyte(offset) # session ID
      if @client
        offset += 2 + message.unpack1("n", offset: offset) # cipher suites
        offset += 1 + message.getbyte(offset) # compression methods
      else
        offset += 3
      end
      @extensions = read_blocks(message.byteslice((offset + 2)..)).to_h
    end

    def retry_request?
      !@client && @random == HELLO_RETRY_REQUEST_RANDOM
    end

    # The groups a ClientHello offers, in its order.
    def supported_groups
      extensions.fetch(SUPPORTED_GROUPS).byteslice(2..).unpack("n*").map { |id| GROUPS.fetch(id, id) }
    end

    # The groups a ClientHello has key shares for, in its order.
    def key_share_groups
      read_blocks(extensions.fetch(KEY_SHARE).byteslice(2..)).map { |id, _key| GROUPS.fetch(id, id) }
    end

    # The group a ServerHello or a HelloRetryRequest chose.
    def selected_group
      id = extensions.fetch(KEY_SHARE).unpack1("n")
      GROUPS.fetch(id, id)
    end

    private

    # Extensions and key shares alike: an ID, a length, then that much data.
    def read_blocks(data)
      blocks = []
      until data.empty?
        id, length = data.unpack("nn")
        blocks << [id, data.byteslice(4, length)]
        data = data.byteslice((4 + length)..)
      end
      blocks
    end
  end

  # An Initial packet with its protection removed (RFC 9001 section 5, RFC
  # 9369 section 3.3). The keys come from the Destination Connection ID of the
  # client's first packet, so a test can read either end's, and write one back
  # with another TLS message in it.
  class InitialPacket
    # first_bits is the long header bit and the packet type of an Initial.
    Version = Struct.new(:salt, :label_prefix, :first_bits)
    VERSIONS = {
      0x00000001 => Version.new(["38762cf7f55934b34d179ae6a4c80cadccbb7f0a"].pack("H*"), "quic", 0x80),
      0x6b3343cf => Version.new(["0dede3def700a6db819381be6e269dcbf9bd2ed9"].pack("H*"), "quicv2", 0x90)
    }.freeze
    TAG_LENGTH = 16

    # Whether a datagram starts with an Initial packet.
    def self.initial?(packet)
      version = VERSIONS[packet.byteslice(1, 4).unpack1("N")]
      !version.nil? && packet.getbyte(0) & 0xb0 == version.first_bits
    end

    # sender is "client" or "server".
    def initialize(packet, client_dcid:, sender:)
      version = VERSIONS.fetch(packet.byteslice(1, 4).unpack1("N"))
      secret = expand_label(hmac(version.salt, client_dcid), "#{sender} in", 32)
      @key = expand_label(secret, "#{version.label_prefix} key", 16)
      @iv = expand_label(secret, "#{version.label_prefix} iv", 12)
      @hp = expand_label(secret, "#{version.label_prefix} hp", 16)

      pn_offset, length = locate_packet_number(packet)
      mask = header_mask(packet, pn_offset)
      first = packet.getbyte(0) ^ (mask.getbyte(0) & 0x0f)
      pn_length = (first & 0x03) + 1
      pn = xor(packet.byteslice(pn_offset, pn_length), mask.byteslice(1, pn_length))
      @pn_offset = pn_offset
      @header = [first].pack("C") + packet.byteslice(1, pn_offset - 1) + pn
      @nonce = xor(@iv, pn.rjust(12, "\0".b))
      @payload = decrypt(packet.byteslice(@header.bytesize, length - pn_length))
    end

    # [position, data] of each CRYPTO frame, in the order of the packet:
    # ngtcp2's client cuts its ClientHello into pieces and shuffles them.
    def crypto_frames
      frames = []
      offset = 0
      while offset < @payload.bytesize
        type = @payload.getbyte(offset)
        offset += 1
        case type
        when 0x00, 0x01 then next # PADDING, PING
        when 0x02 # ACK
          _largest, offset = read_varint(@payload, offset)
          _delay, offset = read_varint(@payload, offset)
          ranges, offset = read_varint(@payload, offset)
          (1 + 2 * ranges).times { _, offset = read_varint(@payload, offset) }
        when 0x06 # CRYPTO
          position, offset = read_varint(@payload, offset)
          length, offset = read_varint(@payload, offset)
          frames << [position, @payload.byteslice(offset, length)]
          offset += length
        else raise "unexpected frame type #{type}"
        end
      end
      frames
    end

    # The packet again, protected, with data in a single CRYPTO frame and
    # PADDING up to the length it had, which the header carries.
    def with_crypto(data)
      frame = [0x06, 0, 0x4000 | data.bytesize].pack("CCn") + data
      packet = @header + encrypt(frame.ljust(@payload.bytesize, "\0".b))
      mask = header_mask(packet, @pn_offset)
      pn_length = @header.bytesize - @pn_offset
      packet.setbyte(0, packet.getbyte(0) ^ (mask.getbyte(0) & 0x0f))
      packet[@pn_offset, pn_length] = xor(packet.byteslice(@pn_offset, pn_length), mask.byteslice(1, pn_length))
      packet
    end

    private

    # Where the packet number starts, and how long it and the payload are.
    def locate_packet_number(packet)
      offset = 5
      2.times { offset += 1 + packet.getbyte(offset) } # DCID, SCID
      token_length, offset = read_varint(packet, offset)
      length, offset = read_varint(packet, offset + token_length)
      [offset, length]
    end

    def read_varint(packet, offset)
      size = 1 << (packet.getbyte(offset) >> 6)
      value = packet.byteslice(offset, size).bytes.inject { |acc, byte| (acc << 8) | byte }
      [value & ((1 << (size * 8 - 2)) - 1), offset + size]
    end

    def header_mask(packet, pn_offset)
      cipher = OpenSSL::Cipher.new("aes-128-ecb").encrypt
      cipher.key = @hp
      cipher.update(packet.byteslice(pn_offset + 4, 16))
    end

    def decrypt(data)
      cipher = gcm(:decrypt)
      cipher.auth_tag = data.byteslice(-TAG_LENGTH, TAG_LENGTH)
      cipher.auth_data = @header
      cipher.update(data.byteslice(0, data.bytesize - TAG_LENGTH)) + cipher.final
    end

    def encrypt(payload)
      cipher = gcm(:encrypt)
      cipher.auth_data = @header
      cipher.update(payload) + cipher.final + cipher.auth_tag(TAG_LENGTH)
    end

    def gcm(direction)
      cipher = OpenSSL::Cipher.new("aes-128-gcm").public_send(direction)
      cipher.key = @key
      cipher.iv = @nonce
      cipher
    end

    # HKDF-Expand-Label of TLS 1.3, for no more than one block of SHA-256.
    def expand_label(secret, label, length)
      label = "tls13 #{label}"
      hmac(secret, [length, label.bytesize, label, 0, 1].pack("nCa*CC")).byteslice(0, length)
    end

    def hmac(key, data) = OpenSSL::HMAC.digest("SHA256", key, data)

    def xor(left, right) = left.bytes.zip(right.bytes).map { |a, b| a ^ b }.pack("C*")
  end
end

module TestStreams
  # Build a bare QUIC::Stream for tests that exercise the in-Ruby state
  # machine (initiator lookup, recv_buffer mutation, the send buffer)
  # without needing a completed handshake. The C-side quic_stream_t is
  # zero-initialized by the alloc func; we only have to wire the Ruby ivars.
  def build_stream(id:, client: nil)
    QUIC::Stream.allocate.tap do |s|
      s.instance_variable_set(:@id, id)
      s.instance_variable_set(:@client, client)
      s.instance_variable_set(:@recv_buffer, String.new(encoding: Encoding::BINARY))
    end
  end
end
