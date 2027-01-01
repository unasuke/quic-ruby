# frozen_string_literal: true

require "test_helper"
require "pathname"

# QUIC::Connection::Server._accept, driven without sockets or threads: an
# Initial packet from a Client goes straight into _accept and #read_pkt.
class TestQUICServer < Minitest::Test
  include TestCertificates

  LOCAL_SOCKADDR = Addrinfo.udp("127.0.0.1", 4433).to_sockaddr
  REMOTE_SOCKADDR = Addrinfo.udp("127.0.0.1", 50000).to_sockaddr

  def test_new_is_private
    assert_raises(NoMethodError) { QUIC::Connection::Server.new }
  end

  # .allocate skips _accept, so there is no ngtcp2 connection behind the
  # object. Its methods must raise rather than hand ngtcp2 a NULL.
  def test_allocated_server_raises_invalid_state
    server = QUIC::Connection::Server.allocate
    %i[handshake_completed? write_pkt open_bidi_stream remote_address alpn_protocol cipher_suite].each do |name|
      error = assert_raises(QUIC::Error::InvalidState, name.to_s) { server.public_send(name) }
      assert_equal "the connection was never opened", error.message
    end
  end

  # The check comes before the wait for the first datagram: a sock that
  # cannot even receive shows it never got that far.
  def test_accept_raises_on_qlog_dir_that_is_not_a_writable_directory
    Dir.mktmpdir do |dir|
      missing = File.join(dir, "missing")
      error = assert_raises(ArgumentError) do
        QUIC::Connection::Server.accept(
          sock: Object.new,
          certificate_path: loopback_credentials.certificate_path,
          private_key_path: loopback_credentials.private_key_path,
          settings: QUIC::Settings.default.with(alpn: ["perf"], qlog_dir: missing)
        )
      end
      assert_equal "qlog_dir is not a writable directory: #{missing}", error.message
    end
  end

  def test_accept_raises_on_missing_keywords
    keywords = "initial_packet, local_sockaddr, remote_sockaddr, certificate_path, " \
      "private_key_path, transport_params, settings"

    error = assert_raises(ArgumentError) { QUIC::Connection::Server._accept }
    assert_equal "missing keywords: #{keywords}", error.message

    error = assert_raises(ArgumentError) do
      QUIC::Connection::Server._accept(**accept_args(certificate_path: nil))
    end
    assert_equal "all keywords required: #{keywords}", error.message
  end

  # An empty datagram must not reach ngtcp2_pkt_decode_version_cid, which
  # asserts on it. A truncated Initial fails ngtcp2_accept's 1200-byte
  # minimum, and a short header packet cannot start a connection.
  def test_accept_raises_on_unacceptable_first_packet
    packets = ["".b, client_initial.byteslice(0, 100), "\x40".b + ("\x00" * 1199).b]
    packets.each do |packet|
      error = assert_raises(QUIC::Error::Proto) do
        QUIC::Connection::Server._accept(**accept_args(initial_packet: packet))
      end
      assert_equal "not an acceptable Initial packet", error.message
      assert_nil error.code
    end
  end

  def test_accept_raises_on_unsupported_version
    packet = client_initial
    packet[1, 4] = [0x1a2a3a4a].pack("N")

    error = assert_raises(QUIC::Error::Proto) do
      QUIC::Connection::Server._accept(**accept_args(initial_packet: packet))
    end
    assert_equal "unsupported QUIC version 0x1a2a3a4a (Version Negotiation is not implemented)", error.message
    assert_nil error.code
  end

  # A version ngtcp2 knows but the Settings do not take reads to the caller
  # like one ngtcp2 does not know.
  def test_accept_raises_on_a_version_the_settings_do_not_take
    v1_only = QUIC::Settings.default.with(alpn: ["perf"], preferred_versions: [:v1], available_versions: [:v1])
    packet = client_initial(version: :v2)

    error = assert_raises(QUIC::Error::Proto) do
      QUIC::Connection::Server._accept(**accept_args(initial_packet: packet, settings: v1_only))
    end
    assert_equal "unsupported QUIC version 0x6b3343cf (Version Negotiation is not implemented)", error.message
    assert_nil error.code
  end

  # A version in either list is taken.
  def test_accept_takes_a_version_in_available_versions_only
    settings = QUIC::Settings.default.with(alpn: ["perf"], preferred_versions: [:v1], available_versions: [:v2, :v1])
    server = QUIC::Connection::Server._accept(**accept_args(initial_packet: client_initial(version: :v2), settings: settings))
    assert_instance_of QUIC::Connection::Server, server
  end

  # A server reads version too, so that sharing one wrong Settings between
  # a client and a server fails on both.
  def test_accept_raises_on_bad_version_settings
    {
      {version: :v3} => "version must be :v1 or :v2 (got :v3)",
      {preferred_versions: []} => "preferred_versions must be a non-empty Array of :v1 and :v2 (got [])",
      {available_versions: [:v2, :v2]} => "available_versions lists :v2 more than once"
    }.each do |fields, message|
      error = assert_raises(ArgumentError) do
        QUIC::Connection::Server._accept(**accept_args(settings: QUIC::Settings.default.with(alpn: ["perf"], **fields)))
      end
      assert_equal message, error.message
    end
  end

  def test_accept_raises_on_a_bad_qlog_max_bytes
    {0 => "0", -1 => "-1", 1.5 => "1.5", "1" => '"1"', 2**63 => (2**63).to_s}.each do |value, shown|
      error = assert_raises(ArgumentError) do
        QUIC::Connection::Server._accept(**accept_args(settings: QUIC::Settings.default.with(alpn: ["perf"], qlog_max_bytes: value)))
      end
      assert_equal "qlog_max_bytes must be a positive Integer or nil (got #{shown})", error.message
    end
  end

  def test_accept_takes_nil_and_the_largest_qlog_max_bytes
    [nil, 2**63 - 1].each do |value|
      settings = QUIC::Settings.default.with(alpn: ["perf"], qlog_max_bytes: value)
      assert_instance_of QUIC::Connection::Server, QUIC::Connection::Server._accept(**accept_args(settings: settings))
    end
  end

  def test_accept_raises_on_empty_alpn
    error = assert_raises(ArgumentError) do
      QUIC::Connection::Server._accept(**accept_args(settings: QUIC::Settings.default))
    end
    assert_equal "alpn must not be empty for a server", error.message
  end

  def test_accept_raises_on_non_path_certificate_path
    error = assert_raises(ArgumentError) do
      QUIC::Connection::Server._accept(**accept_args(certificate_path: 1))
    end
    assert_equal "certificate_path must be a String or Pathname (got Integer)", error.message
  end

  def test_accept_raises_on_missing_certificate
    Dir.mktmpdir do |dir|
      path = File.join(dir, "missing.pem")
      error = assert_raises(ArgumentError) do
        QUIC::Connection::Server._accept(**accept_args(certificate_path: path))
      end
      assert_equal "failed to load certificate: #{path}", error.message
    end
  end

  def test_accept_raises_on_certificate_file_without_certificates
    path = loopback_credentials.private_key_path
    error = assert_raises(ArgumentError) do
      QUIC::Connection::Server._accept(**accept_args(certificate_path: path))
    end
    assert_equal "failed to load certificate: #{path}", error.message
  end

  def test_accept_raises_on_broken_certificate_chain
    Dir.mktmpdir do |dir|
      path = File.join(dir, "chain.pem")
      File.write(path, File.read(loopback_credentials.certificate_path) +
        "-----BEGIN CERTIFICATE-----\n!!!!\n-----END CERTIFICATE-----\n")
      error = assert_raises(ArgumentError) do
        QUIC::Connection::Server._accept(**accept_args(certificate_path: path))
      end
      assert_equal "failed to load certificate: #{path}", error.message
    end
  end

  def test_accept_raises_on_missing_private_key
    Dir.mktmpdir do |dir|
      path = File.join(dir, "missing.key")
      error = assert_raises(ArgumentError) do
        QUIC::Connection::Server._accept(**accept_args(private_key_path: path))
      end
      assert_equal "failed to load private key: #{path}", error.message
    end
  end

  def test_accept_raises_on_mismatched_private_key
    Dir.mktmpdir do |dir|
      path = File.join(dir, "other.key")
      File.write(path, OpenSSL::PKey::EC.generate("prime256v1").private_to_pem)
      error = assert_raises(ArgumentError) do
        QUIC::Connection::Server._accept(**accept_args(private_key_path: path))
      end
      assert_equal "private key does not match certificate: #{path}", error.message
    end
  end

  # picotls signs with RSA, P-256, P-384, P-521 and Ed25519 keys only, so a
  # certificate and key on secp256k1 get past the match check and then fail.
  def test_accept_raises_on_unsupported_private_key_type
    key = begin
      OpenSSL::PKey::EC.generate("secp256k1")
    rescue OpenSSL::PKey::PKeyError
      skip "the host libcrypto does not provide secp256k1"
    end

    Dir.mktmpdir do |dir|
      certificate_path = File.join(dir, "k1.pem")
      private_key_path = File.join(dir, "k1.key")
      File.write(certificate_path, self_signed_certificate_pem(key))
      File.write(private_key_path, key.private_to_pem)
      error = assert_raises(ArgumentError) do
        QUIC::Connection::Server._accept(
          **accept_args(certificate_path: certificate_path, private_key_path: private_key_path)
        )
      end
      assert_equal "unsupported private key type: #{private_key_path}", error.message
    end
  end

  def test_accept_returns_server
    server = QUIC::Connection::Server._accept(**accept_args)
    assert_instance_of QUIC::Connection::Server, server
    assert_equal false, server.handshake_completed?
  end

  def test_accept_accepts_pathname_paths
    server = QUIC::Connection::Server._accept(
      **accept_args(
        certificate_path: Pathname(loopback_credentials.certificate_path),
        private_key_path: Pathname(loopback_credentials.private_key_path)
      )
    )
    assert_instance_of QUIC::Connection::Server, server
  end

  # The server's first reply needs the certificate, the signature and the
  # ALPN choice, so this covers the whole TLS setup.
  def test_server_responds_to_client_initial
    initial = client_initial
    server = QUIC::Connection::Server._accept(**accept_args(initial_packet: initial))
    feed_initial(server, initial)

    pkt = server.write_pkt
    refute_nil pkt
    # With the default Settings on both ends the server moves the client to
    # v2, whose Initial packet type is 0b01 (RFC 9369 section 3.2): long
    # header and fixed bit set, 0b1101_xxxx.
    assert_equal 0xd0, pkt.getbyte(0) & 0xf0
    assert_equal [0x6b3343cf], pkt.byteslice(1, 4).unpack("N")
  end

  # RFC 9369 section 4.1: every CRYPTO frame of the server goes out in the
  # negotiated version, and a HelloRetryRequest is the first. A client that
  # got it in v1 would drop the ServerHello that follows in v2.
  def test_hello_retry_request_goes_out_in_the_negotiated_version
    {[:v2, :v1] => 0x6b3343cf, [:v1] => 0x00000001}.each do |available_versions, negotiated|
      initial = without_usable_key_share(client_initial(available_versions: available_versions))
      server = QUIC::Connection::Server._accept(**accept_args(initial_packet: initial))
      feed_initial(server, initial)

      pkt = server.write_pkt
      assert_equal [negotiated], pkt.byteslice(1, 4).unpack("N")
      client_dcid = initial.byteslice(6, initial.getbyte(5))
      server_hello = InitialPacket.new(pkt, client_dcid: client_dcid, sender: "server").crypto
      # The Random that makes a ServerHello a HelloRetryRequest (RFC 8446
      # section 4.1.3), after the message's type, length and version.
      assert_equal OpenSSL::Digest.digest("SHA256", "HelloRetryRequest"), server_hello.byteslice(6, 32)
    end
  end

  def test_server_rejects_client_without_common_alpn
    initial = client_initial(alpn: ["h3"])
    server = QUIC::Connection::Server._accept(**accept_args(initial_packet: initial))

    error = assert_raises(QUIC::Error::CryptoError) { feed_initial(server, initial) }
    assert_equal 120, error.tls_alert # no_application_protocol
  end

  # The ALPN copy, the certificate list and the signer live outside Ruby's
  # heap. Build them from settings nothing else references, compact, and
  # make sure the server can still answer.
  def test_server_survives_gc_compaction
    initial = client_initial
    server = QUIC::Connection::Server._accept(**accept_args(initial_packet: initial))

    GC.start
    GC.verify_compaction_references(expand_heap: true, toward: :empty)

    feed_initial(server, initial)
    refute_nil server.write_pkt
  end

  # An Initial packet with its protection removed (RFC 9001 section 5, RFC
  # 9369 section 3.3). The keys come from the Destination Connection ID of the
  # client's first packet, so a test can read either end's, and write one back
  # with another TLS message in it.
  class InitialPacket
    Version = Struct.new(:salt, :label_prefix)
    VERSIONS = {
      0x00000001 => Version.new(["38762cf7f55934b34d179ae6a4c80cadccbb7f0a"].pack("H*"), "quic"),
      0x6b3343cf => Version.new(["0dede3def700a6db819381be6e269dcbf9bd2ed9"].pack("H*"), "quicv2")
    }.freeze
    TAG_LENGTH = 16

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

    # The data of the CRYPTO frames in order: ngtcp2's client cuts its
    # ClientHello into pieces and shuffles them.
    def crypto
      pieces = {}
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
          pieces[position] = @payload.byteslice(offset, length)
          offset += length
        else raise "unexpected frame type #{type}"
        end
      end
      pieces.sort.map(&:last).join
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
  private_constant :InitialPacket

  private

  # The first Initial packet of a Client offering alpn. It has to share an
  # ALPN with the server for the handshake to get anywhere.
  def client_initial(alpn: ["perf"], **settings)
    QUIC::Connection::Client.new(
      host: "127.0.0.1", port: 443, settings: QUIC::Settings.default.with(alpn: alpn, **settings)
    ).write_pkt
  end

  # A client's first Initial, with the key share moved to a group no server
  # knows (a GREASE value) while supported_groups stays. The server has to
  # ask for another with a HelloRetryRequest, which no Client gets
  # otherwise: its key share is for X25519, which every Server takes.
  def without_usable_key_share(initial)
    dcid = initial.byteslice(6, initial.getbyte(5))
    packet = InitialPacket.new(initial, client_dcid: dcid, sender: "client")
    # The key_share extension up to the key: its type and length, the length
    # of the list, then x25519 and the length of the key.
    key_share = [0x0033, 38, 36, 0x001d, 32].pack("n*")
    client_hello = packet.crypto
    assert_equal 1, client_hello.scan(key_share).size

    packet.with_crypto(client_hello.sub(key_share, [0x0033, 38, 36, 0x0a0a, 32].pack("n*")))
  end

  def accept_args(**overrides)
    {
      initial_packet: client_initial,
      local_sockaddr: LOCAL_SOCKADDR,
      remote_sockaddr: REMOTE_SOCKADDR,
      certificate_path: loopback_credentials.certificate_path,
      private_key_path: loopback_credentials.private_key_path,
      transport_params: QUIC::TransportParams.default,
      settings: QUIC::Settings.default.with(alpn: ["perf"])
    }.merge(overrides)
  end

  def feed_initial(server, packet)
    server.read_pkt(packet, local_sockaddr: LOCAL_SOCKADDR, remote_sockaddr: REMOTE_SOCKADDR)
  end

  def self_signed_certificate_pem(key)
    name = OpenSSL::X509::Name.parse("/CN=localhost")
    cert = OpenSSL::X509::Certificate.new
    cert.version = 2
    cert.serial = 1
    cert.subject = name
    cert.issuer = name
    cert.public_key = key
    cert.not_before = Time.now - 60
    cert.not_after = Time.now + 86_400
    cert.sign(key, OpenSSL::Digest.new("SHA256"))
    cert.to_pem
  end
end
