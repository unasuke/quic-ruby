# frozen_string_literal: true

require "test_helper"

class TestQUICClient < Minitest::Test
  include TestCertificates
  include TestEndpointNetwork
  include TestInitialPackets
  include TestPostQuantum
  include TestStreams
  include TestQlog

  def test_connection_client_initializes
    client = QUIC::Connection::Client.new(host: "127.0.0.1", port: 443)
    assert_instance_of QUIC::Connection::Client, client
  end

  # .allocate skips _open, so there is no ngtcp2 connection behind the
  # object. Its methods must raise rather than hand ngtcp2 a NULL.
  def test_allocated_client_raises_invalid_state
    client = QUIC::Connection::Client.allocate
    %i[handshake_completed? write_pkt open_bidi_stream remote_address alpn_protocol cipher_suite].each do |name|
      error = assert_raises(QUIC::Error::InvalidState, name.to_s) { client.public_send(name) }
      assert_equal "the connection was never opened", error.message
    end
  end

  def test_open_bidi_stream_raises_before_handshake
    # Without a completed handshake the server's transport parameters have
    # not arrived, so ngtcp2 reports NGTCP2_ERR_STREAM_ID_BLOCKED. This is
    # mapped to QUIC::Error::Unknown via the default switch arm.
    client = QUIC::Connection::Client.new(host: "127.0.0.1", port: 443)
    err = assert_raises(QUIC::Error) { client.open_bidi_stream }
    assert_match(/STREAM_ID_BLOCKED/, err.message)
  end

  def test_open_uni_stream_raises_before_handshake
    client = QUIC::Connection::Client.new(host: "127.0.0.1", port: 443)
    err = assert_raises(QUIC::Error) { client.open_uni_stream }
    assert_match(/STREAM_ID_BLOCKED/, err.message)
  end

  def test_write_pkt_returns_initial_packet
    client = QUIC::Connection::Client.new(host: "127.0.0.1", port: 443)
    buf = client.write_pkt
    refute_nil buf
    assert_instance_of String, buf
    assert_predicate buf.bytesize, :positive?
    assert_equal Encoding::ASCII_8BIT, buf.encoding
    assert_equal 0xc0, buf.unpack1("C") & 0xc0
  end

  def test_write_pkt_returns_nil_after_draining_initial_flight
    client = QUIC::Connection::Client.new(host: "127.0.0.1", port: 443)
    packets = []
    16.times do
      pkt = client.write_pkt
      break if pkt.nil?
      packets << pkt
    end
    refute_empty packets, "expected at least one Initial packet from the first flight"
    assert_nil client.write_pkt, "expected nil once the Initial flight is drained"
  end

  # #write_pkt picks a stream to send from @streams without raising: it
  # skips a value that is not a QUIC::Stream, and an @streams that is not a
  # Hash holds no stream at all.
  def test_write_pkt_skips_what_is_not_a_stream_in_streams
    client = QUIC::Connection::Client.new(host: "127.0.0.1", port: 443)
    client.instance_variable_get(:@streams)[0] = :not_a_stream
    assert_equal 0xc0, client.write_pkt.unpack1("C") & 0xc0

    client = QUIC::Connection::Client.new(host: "127.0.0.1", port: 443)
    client.instance_variable_set(:@streams, nil)
    assert_equal 0xc0, client.write_pkt.unpack1("C") & 0xc0
  end

  def test_write_pkt_reuses_provided_binary_buffer
    client = QUIC::Connection::Client.new(host: "127.0.0.1", port: 443)
    buf = String.new(capacity: 1200, encoding: Encoding::BINARY)
    assert_same buf, client.write_pkt(buf)
  end

  def test_write_pkt_raises_on_utf8_buffer
    client = QUIC::Connection::Client.new(host: "127.0.0.1", port: 443)
    buf = String.new("", encoding: Encoding::UTF_8)
    assert_raises(ArgumentError) { client.write_pkt(buf) }
  end

  def test_read_pkt_raises_on_utf8_packet
    client = QUIC::Connection::Client.new(host: "127.0.0.1", port: 443)
    sockaddr = Addrinfo.udp("127.0.0.1", 0).to_sockaddr
    utf8_packet = String.new("\x00", encoding: Encoding::UTF_8)
    assert_raises(ArgumentError) do
      client.read_pkt(utf8_packet, local_sockaddr: sockaddr, remote_sockaddr: sockaddr)
    end
  end

  def test_read_pkt_raises_on_utf8_local_sockaddr
    client = QUIC::Connection::Client.new(host: "127.0.0.1", port: 443)
    sockaddr = Addrinfo.udp("127.0.0.1", 0).to_sockaddr
    binary_packet = String.new("\x00", encoding: Encoding::BINARY)
    utf8_addr = String.new("invalid", encoding: Encoding::UTF_8)
    assert_raises(ArgumentError) do
      client.read_pkt(binary_packet, local_sockaddr: utf8_addr, remote_sockaddr: sockaddr)
    end
  end

  def test_read_pkt_raises_on_utf8_remote_sockaddr
    client = QUIC::Connection::Client.new(host: "127.0.0.1", port: 443)
    sockaddr = Addrinfo.udp("127.0.0.1", 0).to_sockaddr
    binary_packet = String.new("\x00", encoding: Encoding::BINARY)
    utf8_addr = String.new("invalid", encoding: Encoding::UTF_8)
    assert_raises(ArgumentError) do
      client.read_pkt(binary_packet, local_sockaddr: sockaddr, remote_sockaddr: utf8_addr)
    end
  end

  def test_new_raises_on_qlog_dir_that_is_not_a_writable_directory
    Dir.mktmpdir do |dir|
      file = File.join(dir, "file").tap { |path| File.write(path, "") }
      [File.join(dir, "missing"), file].each do |qlog_dir|
        error = assert_raises(ArgumentError) do
          QUIC::Connection::Client.new(
            host: "127.0.0.1", port: 443, settings: QUIC::Settings.default.with(qlog_dir: qlog_dir)
          )
        end
        assert_equal "qlog_dir is not a writable directory: #{qlog_dir}", error.message
      end
    end
  end

  def test_new_opens_a_qlog_file_named_after_its_scid
    Dir.mktmpdir do |dir|
      QUIC::Connection::Client.new(host: "127.0.0.1", port: 443, settings: QUIC::Settings.default.with(qlog_dir: dir))
      assert_equal 1, Dir.children(dir).size
      assert_match(/\A\h{16}\.sqlog\z/, Dir.children(dir).first)
    end
  end

  def test_qlog_path_and_flush_qlog_without_qlog_dir
    client = QUIC::Connection::Client.new(host: "127.0.0.1", port: 443)
    assert_nil client.qlog_path
    assert_nil client.flush_qlog
  end

  # What ngtcp2 logs while Client.new makes the connection, far less than the
  # 16 KiB buffer, stays in the buffer until #flush_qlog writes it out.
  # Client.new builds no packet, so this does not depend on timing.
  def test_flush_qlog_writes_out_the_buffered_records
    Dir.mktmpdir do |dir|
      client = QUIC::Connection::Client.new(host: "127.0.0.1", port: 443, settings: QUIC::Settings.default.with(qlog_dir: dir))
      assert_equal 0, File.size(client.qlog_path)
      assert_nil client.flush_qlog
      assert_qlog_records(client.qlog_path)
    end
  end

  def test_qlog_path_is_the_absolute_path_of_the_qlog_file
    Dir.mktmpdir do |dir|
      client = QUIC::Connection::Client.new(host: "127.0.0.1", port: 443, settings: QUIC::Settings.default.with(qlog_dir: dir))
      assert_equal File.join(File.expand_path(dir), Dir.children(dir).first), client.qlog_path
      assert_predicate client.qlog_path, :frozen?
      assert_same client.qlog_path, client.qlog_path
    end
  end

  # A relative qlog_dir is taken from the current directory when the
  # connection is made, and the path keeps naming that file after a chdir.
  def test_qlog_path_of_a_relative_qlog_dir_survives_a_chdir
    Dir.mktmpdir do |dir|
      client = cwd = nil
      Dir.chdir(dir) do
        Dir.mkdir("qlog")
        # Dir.pwd rather than dir, which may lie under a symbolic link.
        cwd = Dir.pwd
        client = QUIC::Connection::Client.new(host: "127.0.0.1", port: 443, settings: QUIC::Settings.default.with(qlog_dir: "qlog"))
      end
      assert_equal File.join(cwd, "qlog", Dir.children(File.join(dir, "qlog")).first), client.qlog_path
    end
  end

  # A Client nobody answers times out idle, after max(max_idle_timeout,
  # 3 PTO): about 100 ms here. Its qlog file is closed by then, without
  # waiting for GC.
  def test_idle_timeout_closes_the_qlog_file
    without_gc do
      Dir.mktmpdir do |dir|
        client = QUIC::Connection::Client.new(
          host: "127.0.0.1", port: 443,
          transport_params: QUIC::TransportParams.default.with(max_idle_timeout: 100_000_000),
          settings: QUIC::Settings.default.with(initial_rtt: 10_000_000, qlog_dir: dir)
        )
        deadline = Process.clock_gettime(Process::CLOCK_MONOTONIC) + 5
        assert_raises(QUIC::Error::Closed) do
          loop do
            flunk "no idle timeout within 5 seconds" if Process.clock_gettime(Process::CLOCK_MONOTONIC) > deadline
            loop { break if client.write_pkt.nil? } # into the void
            now = Process.clock_gettime(Process::CLOCK_MONOTONIC, :nanosecond)
            sleep([client.expiry - now, 0].max / 1e9)
            client.handle_expiry
          end
        end
        path = File.join(dir, Dir.children(dir).first)
        assert_qlog_closed(path, connection_close: false)
        assert_equal path, client.qlog_path
        size = File.size(path)
        client.flush_qlog
        assert_equal size, File.size(path)
      end
    end
  end

  # Transport parameters are read before the qlog file is opened, so a bad
  # one leaves no file behind, open or not.
  def test_new_with_invalid_transport_params_leaves_no_qlog_file
    without_gc do
      Dir.mktmpdir do |dir|
        assert_raises(TypeError) do
          QUIC::Connection::Client.new(
            host: "127.0.0.1", port: 443,
            transport_params: QUIC::TransportParams.default.with(initial_max_data: "x"),
            settings: QUIC::Settings.default.with(qlog_dir: dir)
          )
        end
        assert_empty Dir.children(dir)
      end
    end
  end

  # ngtcp2 copies an address by its length into room for a sockaddr_in6, so
  # only an AF_INET or AF_INET6 sockaddr of its exact size may get through.
  def test_read_pkt_raises_on_anything_but_an_inet_sockaddr
    client = QUIC::Connection::Client.new(host: "127.0.0.1", port: 443)
    sockaddr = Addrinfo.udp("127.0.0.1", 0).to_sockaddr
    binary_packet = String.new("\x00", encoding: Encoding::BINARY)
    ["x".b * 256, "".b, sockaddr + "\x00".b, Addrinfo.unix("/tmp/quic.sock").to_sockaddr].each do |bad|
      error = assert_raises(ArgumentError) do
        client.read_pkt(binary_packet, local_sockaddr: sockaddr, remote_sockaddr: bad)
      end
      assert_equal "remote_sockaddr must be an AF_INET or AF_INET6 sockaddr (Addrinfo#to_sockaddr)", error.message
    end
  end

  def test_handshake_completed_is_false_initially
    client = QUIC::Connection::Client.new(host: "127.0.0.1", port: 443)
    assert_equal false, client.handshake_completed?
  end

  def test_in_closing_period_is_false_initially
    client = QUIC::Connection::Client.new(host: "127.0.0.1", port: 443)
    assert_equal false, client.in_closing_period?
  end

  def test_in_draining_period_is_false_initially
    client = QUIC::Connection::Client.new(host: "127.0.0.1", port: 443)
    assert_equal false, client.in_draining_period?
  end

  def test_expiry_returns_integer_after_init
    client = QUIC::Connection::Client.new(host: "127.0.0.1", port: 443)
    expiry = client.expiry
    assert_kind_of Integer, expiry
    assert_predicate expiry, :positive?
  end

  def test_handle_expiry_does_not_raise_after_init
    client = QUIC::Connection::Client.new(host: "127.0.0.1", port: 443)
    assert_nil client.handle_expiry
  end

  def test_alpn_with_h3_does_not_raise_during_open
    settings = QUIC::Settings.default.with(alpn: ["h3"])
    client = QUIC::Connection::Client.new(host: "127.0.0.1", port: 443, settings: settings)
    assert_instance_of QUIC::Connection::Client, client
  end

  # Open a client through _open so server_name can differ from the address.
  # Nothing is sent, so no server is needed.
  def open_client(settings: QUIC::Settings.default, server_name: "example.com")
    QUIC::Connection::Client._open(
      local_sockaddr: Addrinfo.udp("0.0.0.0", 0).to_sockaddr,
      remote_sockaddr: Addrinfo.udp("127.0.0.1", 443).to_sockaddr,
      server_name: server_name,
      transport_params: QUIC::TransportParams.default,
      settings: settings
    )
  end

  # The message of the ArgumentError a Client with these key_exchanges raises.
  # It has to be raised before the qlog file is opened.
  def key_exchanges_error(key_exchanges)
    Dir.mktmpdir do |dir|
      settings = QUIC::Settings.default.with(key_exchanges: key_exchanges, qlog_dir: dir)
      error = assert_raises(ArgumentError) { open_client(settings: settings) }
      assert_empty Dir.children(dir)
      error.message
    end
  end

  # The ClientHellos and the ServerHellos of a handshake between a Client
  # offering key_exchanges and an Endpoint that accepts accepted, or whatever
  # it can for nil.
  def handshake_hellos(key_exchanges, accepted: nil)
    net = key_exchange_network(accepted)
    client = net.connect(alpn: ["h3"], ca_file: loopback_credentials.ca_file, key_exchanges: key_exchanges)
    packets = net.record(client)
    net.run_until { client.handshake_completed? }

    %w[client server].map { |sender| hellos(packets[sender], initial: packets["client"].first, sender: sender) }
  end

  def key_exchange_network(accepted)
    creds = loopback_credentials
    endpoint_network(
      QUIC::TLSContext._server(
        certificate_path: creds.certificate_path, private_key_path: creds.private_key_path, alpn: ["h3"],
        key_exchanges: accepted
      )
    )
  end

  # A HelloRetryRequest with supported_versions (TLS 1.3) and the extension
  # given (RFC 8446 section 4.1.4).
  def retry_request(extension)
    extensions = [43, 2, 0x0304].pack("n*") + extension
    body = [0x0303].pack("n") + Hello::HELLO_RETRY_REQUEST_RANDOM +
      [0, 0x1301, 0, extensions.bytesize].pack("CnCn") + extensions
    [(2 << 24) | body.bytesize].pack("N") + body
  end

  # The ClientHellos of a client that has key shares for X25519MLKEM768 and
  # X25519 in its first, and reads a HelloRetryRequest with extension in place
  # of the ServerHello. For those that picotls's server never sends.
  def client_hellos_around_retry(extension)
    net = key_exchange_network(nil)
    client = net.connect(
      alpn: ["h3"], ca_file: loopback_credentials.ca_file, key_exchanges: [:x25519mlkem768, :x25519, :secp384r1],
      preferred_versions: [:v1], available_versions: [:v1]
    )
    packets = net.record(client)
    net.drop = ->(_packet, _client) { true }
    net.step

    initial = packets["client"].first
    server_hello = InitialPacket.new(packets["server"].first, client_dcid: client_dcid(initial), sender: "server")
    client.read_pkt(
      server_hello.with_crypto(retry_request(extension)),
      local_sockaddr: Addrinfo.udp("0.0.0.0", 0).to_sockaddr, remote_sockaddr: client.remote_address.to_sockaddr
    )
    net.step
    hellos(packets["client"], initial: initial, sender: "client")
  end

  # Long header, fixed bit set, Initial packet type (0b1100_xxxx).
  def assert_initial_packet(client)
    pkt = client.write_pkt
    refute_nil pkt
    assert_equal 0xc0, pkt.getbyte(0) & 0xf0
  end

  def test_open_with_default_store_produces_initial
    assert_initial_packet(open_client)
  end

  def test_open_with_ca_file_produces_initial
    Dir.mktmpdir do |dir|
      assert_initial_packet(open_client(settings: QUIC::Settings.default.with(ca_file: write_ca_file(dir))))
    end
  end

  def test_open_raises_on_missing_ca_file
    settings = QUIC::Settings.default.with(ca_file: "/nonexistent/quic-ruby-ca.pem")
    error = assert_raises(ArgumentError) { open_client(settings: settings) }
    assert_match(/failed to load ca_file/, error.message)
  end

  def test_open_raises_on_ca_file_without_certificates
    Dir.mktmpdir do |dir|
      path = File.join(dir, "empty.pem")
      File.write(path, "")
      error = assert_raises(ArgumentError) { open_client(settings: QUIC::Settings.default.with(ca_file: path)) }
      assert_match(/failed to load ca_file/, error.message)
    end
  end

  def test_open_raises_on_ca_path_not_directory
    Dir.mktmpdir do |dir|
      settings = QUIC::Settings.default.with(ca_path: write_ca_file(dir))
      error = assert_raises(ArgumentError) { open_client(settings: settings) }
      assert_match(/ca_path is not a directory/, error.message)
    end
  end

  # Every misconfiguration of the verification settings is an ArgumentError,
  # a wrong type included.
  def test_open_raises_on_non_path_ca_file
    error = assert_raises(ArgumentError) { open_client(settings: QUIC::Settings.default.with(ca_file: 1)) }
    assert_match(/ca_file must be a String or Pathname/, error.message)
  end

  def test_open_ignores_ca_file_with_verify_mode_none
    settings = QUIC::Settings.default.with(verify_mode: :none)
    assert_initial_packet(open_client(settings: settings.with(ca_file: "/nonexistent/quic-ruby-ca.pem")))
    assert_initial_packet(open_client(settings: settings.with(ca_file: 1)))
  end

  # An empty name would make OpenSSL skip the host name check entirely.
  def test_open_raises_on_empty_server_name_when_verifying
    error = assert_raises(ArgumentError) { open_client(server_name: "") }
    assert_match(/server_name must be a non-empty string/, error.message)
  end

  def test_open_raises_on_nul_in_server_name_when_verifying
    assert_raises(ArgumentError) { open_client(server_name: "example.com\0evil") }
  end

  def test_open_allows_empty_server_name_without_verification
    client = open_client(settings: QUIC::Settings.default.with(verify_mode: :none), server_name: "")
    assert_instance_of QUIC::Connection::Client, client
  end

  def test_open_raises_on_unknown_verify_mode
    assert_raises(ArgumentError) { open_client(settings: QUIC::Settings.default.with(verify_mode: :optional)) }
    assert_raises(ArgumentError) { open_client(settings: QUIC::Settings.default.with(verify_mode: "peer")) }
  end

  def test_open_starts_with_the_chosen_version
    assert_equal [0x00000001], open_client.write_pkt.byteslice(1, 4).unpack("N")

    settings = QUIC::Settings.default.with(version: :v2)
    pkt = open_client(settings: settings).write_pkt
    assert_equal [0x6b3343cf], pkt.byteslice(1, 4).unpack("N")
    # A v2 Initial has packet type 0b01 (RFC 9369 section 3.2).
    assert_equal 0xd0, pkt.getbyte(0) & 0xf0
  end

  def test_negotiated_version_is_nil_before_the_server_answers
    assert_nil open_client.negotiated_version
  end

  def test_alpn_protocol_and_cipher_suite_are_nil_before_the_server_answers
    client = QUIC::Connection::Client.new(host: "127.0.0.1", port: 443)
    assert_nil client.alpn_protocol
    assert_nil client.cipher_suite
  end

  def test_open_raises_on_unknown_version
    error = assert_raises(ArgumentError) { open_client(settings: QUIC::Settings.default.with(version: :v3)) }
    assert_equal "version must be :v1 or :v2 (got :v3)", error.message
  end

  # Checked with or without qlog_dir. A Float, a String and an Integer
  # beyond 2**63 - 1 share the message of one that is not positive.
  def test_open_raises_on_a_bad_qlog_max_bytes
    {0 => "0", -1 => "-1", 1.5 => "1.5", "1" => '"1"', 2**63 => (2**63).to_s}.each do |value, shown|
      error = assert_raises(ArgumentError) { open_client(settings: QUIC::Settings.default.with(qlog_max_bytes: value)) }
      assert_equal "qlog_max_bytes must be a positive Integer or nil (got #{shown})", error.message
    end
  end

  def test_open_takes_nil_and_the_largest_qlog_max_bytes
    [nil, 2**63 - 1].each do |value|
      assert_instance_of QUIC::Connection::Client, open_client(settings: QUIC::Settings.default.with(qlog_max_bytes: value))
    end
  end

  # A non-Array, an empty Array and an unknown entry share one message.
  def test_open_raises_on_a_bad_version_list
    {
      [:v3] => "[:v3]",
      [:v1, "v2"] => '[:v1, "v2"]',
      [] => "[]",
      :v2 => ":v2",
      nil => "nil"
    }.each do |value, shown|
      error = assert_raises(ArgumentError) { open_client(settings: QUIC::Settings.default.with(preferred_versions: value)) }
      assert_equal "preferred_versions must be a non-empty Array of :v1 and :v2 (got #{shown})", error.message

      error = assert_raises(ArgumentError) { open_client(settings: QUIC::Settings.default.with(available_versions: value)) }
      assert_equal "available_versions must be a non-empty Array of :v1 and :v2 (got #{shown})", error.message
    end
  end

  def test_open_raises_on_a_duplicate_version
    error = assert_raises(ArgumentError) do
      open_client(settings: QUIC::Settings.default.with(preferred_versions: [:v2, :v1, :v2]))
    end
    assert_equal "preferred_versions lists :v2 more than once", error.message

    error = assert_raises(ArgumentError) do
      open_client(settings: QUIC::Settings.default.with(available_versions: [:v1, :v1]))
    end
    assert_equal "available_versions lists :v1 more than once", error.message
  end

  # A bad list leaves no qlog file behind either.
  def test_open_raises_on_bad_key_exchanges
    {
      [] => "[]",
      :x25519 => ":x25519",
      [:x25519, :x448] => "[:x25519, :x448]",
      ["x25519"] => '["x25519"]',
      [nil] => "[nil]"
    }.each do |value, shown|
      assert_equal "key_exchanges must be nil or a non-empty Array of :x25519mlkem768, :x25519, :secp256r1 " \
        "and :secp384r1 (got #{shown})", key_exchanges_error(value)
    end
    assert_equal "key_exchanges lists :x25519 more than once", key_exchanges_error([:x25519, :secp256r1, :x25519])
  end

  # supported_groups follows the list, and the first of it gets the key share.
  def test_client_offers_the_key_exchanges_in_order
    [[:secp384r1, :x25519, :secp256r1], [:secp256r1]].each do |key_exchanges|
      client = open_client(settings: QUIC::Settings.default.with(key_exchanges: key_exchanges))
      initial = client.write_pkt
      client_hello, = hellos([initial], initial: initial, sender: "client")
      assert_equal key_exchanges, client_hello.supported_groups
      assert_equal key_exchanges.take(1), client_hello.key_share_groups
    end
  end

  # That is what a server accepts too: everything libcrypto can run.
  def test_client_offers_every_key_exchange_by_default
    creds = loopback_credentials
    usable = QUIC::TLSContext.server(
      certificate_path: creds.certificate_path, private_key_path: creds.private_key_path, alpn: ["h3"]
    ).send(:_key_exchanges).map { |name| name.downcase.to_sym }

    client_hellos, = handshake_hellos(nil)
    assert_equal [usable], client_hellos.map(&:supported_groups)
    assert_equal [usable.take_while { |name| name != :secp256r1 }], client_hellos.map(&:key_share_groups)
  end

  # Next to X25519MLKEM768 goes a key share for the first classic one, which
  # is not always X25519, in the order of supported_groups (RFC 8446 section
  # 4.2.8).
  def test_client_sends_a_classic_key_share_next_to_x25519mlkem768
    require_x25519mlkem768
    {
      [:x25519mlkem768, :x25519] => [:x25519mlkem768, :x25519],
      [:x25519mlkem768, :secp256r1, :x25519] => [:x25519mlkem768, :secp256r1],
      [:x25519mlkem768] => [:x25519mlkem768]
    }.each do |key_exchanges, key_shares|
      client_hellos, server_hellos = handshake_hellos(key_exchanges)
      assert_equal [key_exchanges], client_hellos.map(&:supported_groups)
      assert_equal [key_shares], client_hellos.map(&:key_share_groups)
      assert_equal [:x25519mlkem768], server_hellos.map(&:selected_group)
    end
  end

  # No HelloRetryRequest: the server takes the second key share.
  def test_client_goes_on_with_x25519_when_the_server_lacks_x25519mlkem768
    require_x25519mlkem768
    client_hellos, server_hellos = handshake_hellos(
      [:x25519mlkem768, :x25519], accepted: [:secp256r1, :x25519]
    )
    assert_equal 1, client_hellos.size
    assert_equal [false], server_hellos.map(&:retry_request?)
    assert_equal [:x25519], server_hellos.map(&:selected_group)
  end

  # RFC 8446 section 4.1.2: the second ClientHello carries a key share for the
  # group the HelloRetryRequest named, and no other.
  def test_client_answers_a_retry_with_one_key_share
    require_x25519mlkem768
    client_hellos, server_hellos = handshake_hellos(
      [:x25519mlkem768, :x25519, :secp384r1], accepted: [:secp384r1]
    )
    assert_equal [[:x25519mlkem768, :x25519], [:secp384r1]], client_hellos.map(&:key_share_groups)
    assert_equal [true, false], server_hellos.map(&:retry_request?)
  end

  # A HelloRetryRequest that names no group and only carries a cookie gets the
  # same key shares again.
  def test_client_sends_both_key_shares_again_after_a_cookie
    require_x25519mlkem768
    cookie = "a cookie"
    first, second = client_hellos_around_retry([44, 2 + cookie.bytesize, cookie.bytesize].pack("n*") + cookie)
    assert_equal [:x25519mlkem768, :x25519], first.key_share_groups
    assert_equal [:x25519mlkem768, :x25519], second.key_share_groups
    assert_equal cookie, second.extensions.fetch(44).byteslice(2..)
  end

  # RFC 8446 section 4.2.8: a HelloRetryRequest must not name a group the
  # client already sent a key share for, be it the first or the one next to it.
  # The same message for the group it sent none for is answered.
  def test_client_refuses_a_retry_for_a_key_share_it_has_sent
    require_x25519mlkem768
    key_share = ->(group) { [Hello::KEY_SHARE, 2, Hello::GROUPS.key(group)].pack("n*") }

    [:x25519mlkem768, :x25519].each do |group|
      error = assert_raises(QUIC::Error::CryptoError, group.to_s) { client_hellos_around_retry(key_share.call(group)) }
      assert_equal 47, error.tls_alert, group # illegal_parameter
    end

    client_hellos = client_hellos_around_retry(key_share.call(:secp384r1))
    assert_equal [[:x25519mlkem768, :x25519], [:secp384r1]], client_hellos.map(&:key_share_groups)
  end

  # Asking for X25519MLKEM768 alone means no connection without it.
  def test_client_does_not_fall_back_from_x25519mlkem768_alone
    require_x25519mlkem768
    net = key_exchange_network([:x25519])
    client = net.connect(alpn: ["h3"], ca_file: loopback_credentials.ca_file, key_exchanges: [:x25519mlkem768])
    net.run_until { net.error_of(client) }
    assert_instance_of QUIC::Error::Closed, net.error_of(client)

    # Still in the table, for the closing period.
    error = net.endpoint.connections.first.error
    assert_instance_of QUIC::Error::CryptoError, error
    assert_equal 40, error.tls_alert # handshake_failure
  end

  # Clients given up on free both keys, sent or not. AddressSanitizer would
  # report what a plain run only might crash on.
  def test_abandoned_clients_free_their_key_shares
    require_x25519mlkem768
    settings = QUIC::Settings.default.with(key_exchanges: [:x25519mlkem768, :x25519])
    20.times { |i| open_client(settings: settings).then { |client| client.write_pkt if i.even? } }
    GC.start
    assert_initial_packet(open_client(settings: settings))
  end

  # The server has no key share for X25519MLKEM768 to take, and asks for one.
  def test_client_sends_an_x25519mlkem768_key_share_when_asked
    require_x25519mlkem768
    client_hellos, server_hellos = handshake_hellos([:x25519, :x25519mlkem768])
    assert_equal [[:x25519], [:x25519mlkem768]], client_hellos.map(&:key_share_groups)
    assert_equal [true, false], server_hellos.map(&:retry_request?)
    assert_equal [:x25519mlkem768, :x25519mlkem768], server_hellos.map(&:selected_group)
  end

  # ngtcp2 asserts both, so letting either through would abort the process.
  def test_open_raises_when_version_is_missing_from_a_list
    error = assert_raises(ArgumentError) do
      open_client(settings: QUIC::Settings.default.with(version: :v2, preferred_versions: [:v1]))
    end
    assert_equal "version :v2 must be in preferred_versions", error.message

    error = assert_raises(ArgumentError) do
      open_client(settings: QUIC::Settings.default.with(available_versions: [:v2]))
    end
    assert_equal "version :v1 must be in available_versions", error.message
  end

  def test_client_run_raises_not_bound_without_bind
    client = QUIC::Connection::Client.new(host: "127.0.0.1", port: 443)
    assert_raises(QUIC::Error::NotBound) { client.run }
  end

  def test_client_bind_returns_self_and_records_socket
    client = QUIC::Connection::Client.new(host: "127.0.0.1", port: 443)
    sock = UDPSocket.new
    begin
      assert_same client, client.bind(sock)
      assert_same sock, client.bound_socket
    ensure
      sock.close
    end
  end

  # Build a Stream whose @client is a real (handshake-incomplete) Client so
  # the flow control window check kicks in. ngtcp2 reports
  # max_stream_data_left = 0 for unopened streams, which is exactly the
  # condition Stream#write_nonblock should turn into QUIC::Error::WaitWritable.
  def test_stream_write_nonblock_raises_wait_writable_when_window_zero
    client = QUIC::Connection::Client.new(host: "127.0.0.1", port: 443)
    stream = QUIC::Stream.allocate
    stream.instance_variable_set(:@id, 0)
    stream.instance_variable_set(:@client, client)
    stream.instance_variable_set(:@recv_buffer, String.new(encoding: Encoding::BINARY))

    err = assert_raises(QUIC::Error::WaitWritable) { stream.write_nonblock("x") }
    assert_kind_of IO::WaitWritable, err
  end

  # Stream#write blocks by repeatedly calling @client.pump_once, which in
  # turn raises QUIC::Error::NotBound when no socket has been bound. We
  # surface that error verbatim from #write.
  def test_stream_write_raises_not_bound_when_client_not_bound
    client = QUIC::Connection::Client.new(host: "127.0.0.1", port: 443)
    stream = QUIC::Stream.allocate
    stream.instance_variable_set(:@id, 0)
    stream.instance_variable_set(:@client, client)
    stream.instance_variable_set(:@recv_buffer, String.new(encoding: Encoding::BINARY))

    assert_raises(QUIC::Error::NotBound) { stream.write("x") }
  end

  def test_client_close_raises_not_bound_without_bind
    client = QUIC::Connection::Client.new(host: "127.0.0.1", port: 443)
    assert_raises(QUIC::Error::NotBound) { client.close }
  end

  # Before the handshake completes, ngtcp2_conn_write_connection_close
  # returns NGTCP2_ERR_INVALID_STATE. The spec treats this as best-effort,
  # so #close silently no-ops (returns nil without raising). The full
  # handshake -> close -> in_closing_period? path is exercised by the
  # EXTERNAL=1 cloudflare e2e test.
  def test_client_close_returns_nil_when_bound
    client = QUIC::Connection::Client.new(host: "127.0.0.1", port: 443)
    sock = UDPSocket.new
    sock.connect("127.0.0.1", 443)
    client.bind(sock)
    begin
      assert_nil client.close
    ensure
      sock.close
    end
  end

  def test_client_close_accepts_error_code_and_reason_kwargs
    client = QUIC::Connection::Client.new(host: "127.0.0.1", port: 443)
    sock = UDPSocket.new
    sock.connect("127.0.0.1", 443)
    client.bind(sock)
    begin
      assert_nil client.close(error_code: 42, reason: "bye")
    ensure
      sock.close
    end
  end

  def test_close_rejects_unknown_keywords
    client = QUIC::Connection::Client.new(host: "127.0.0.1", port: 443)
    assert_raises(ArgumentError) { client.close(bogus: 1) }
  end

  def test_client_close_is_noop_when_already_closed
    client = QUIC::Connection::Client.new(host: "127.0.0.1", port: 443)
    sock = UDPSocket.new
    sock.connect("127.0.0.1", 443)
    client.bind(sock)
    begin
      client.close
      # Second close should not emit another packet nor raise.
      assert_nil client.close
    ensure
      sock.close
    end
  end

  def test_client_remote_address_is_addrinfo
    client = QUIC::Connection::Client.new(host: "127.0.0.1", port: 443)
    assert_kind_of Addrinfo, client.remote_address
    assert_equal "127.0.0.1", client.remote_address.ip_address
    assert_equal 443, client.remote_address.ip_port
    # The same shape as Addrinfo.udp.
    assert_equal Socket::SOCK_DGRAM, client.remote_address.socktype
    assert_equal Socket::IPPROTO_UDP, client.remote_address.protocol
  end

  def test_client_address_family_inet_pins_ipv4
    client = QUIC::Connection::Client.new(host: "127.0.0.1", port: 443, address_family: :inet)
    assert_equal Socket::AF_INET, client.remote_address.afamily
  end

  def test_client_address_family_inet6_pins_ipv6
    client = QUIC::Connection::Client.new(host: "::1", port: 443, address_family: :inet6)
    assert_equal Socket::AF_INET6, client.remote_address.afamily
  end

  def test_client_address_family_nil_is_phase4_compatible
    client = QUIC::Connection::Client.new(host: "127.0.0.1", port: 443, address_family: nil)
    assert_instance_of QUIC::Connection::Client, client
    assert_equal Socket::AF_INET, client.remote_address.afamily
  end

  def test_client_address_family_unknown_raises_argument_error
    assert_raises(ArgumentError) do
      QUIC::Connection::Client.new(host: "127.0.0.1", port: 443, address_family: :bogus)
    end
  end

  # The Client TypedData holds a VALUE back-reference (owner) that ngtcp2
  # callbacks resolve through. quic_client_compact follows it via
  # rb_gc_location so GC.compact does not leave it stale. Build a live
  # Client with a couple of bare streams registered, force compaction with
  # reference verification, then confirm the object is still coherent.
  def test_client_survives_gc_compaction
    client = QUIC::Connection::Client.new(host: "127.0.0.1", port: 443)
    streams = client.instance_variable_get(:@streams)
    streams[0] = build_stream(id: 0, client: client)
    streams[1] = build_stream(id: 1, client: client)

    GC.verify_compaction_references(expand_heap: true, toward: :empty)

    assert_equal false, client.handshake_completed?
    assert_kind_of Integer, client.expiry
    assert_same client, streams[0].instance_variable_get(:@client)
  end

  # picotls keeps pointers into the ALPN list for the whole handshake, so the
  # client has to own that memory. Drop every Ruby-side reference to the ALPN
  # strings and the Settings by building them inline, force compaction, then
  # confirm an Initial packet is still produced.
  def test_alpn_list_survives_gc_compaction
    client = QUIC::Connection::Client.new(
      host: "127.0.0.1", port: 443,
      settings: QUIC::Settings.default.with(alpn: [+"h3", +"hq-interop"])
    )

    GC.start
    GC.verify_compaction_references(expand_heap: true, toward: :empty)

    pkt = client.write_pkt
    refute_nil pkt
    # Long header, fixed bit set, Initial packet type (0b1100_xxxx).
    assert_equal 0xc0, pkt.getbyte(0) & 0xf0
    # ngtcp2 pads the client's first Initial to at least 1200 bytes.
    assert_operator pkt.bytesize, :>=, 1200
  end

  # The verifier and its X509_STORE reference live in the C struct, outside
  # Ruby's heap. Build a client that owns a store loaded from ca_file (the
  # file itself is gone by the time compaction runs), then make sure it is
  # still usable after compaction.
  def test_client_with_ca_file_survives_gc_compaction
    client = Dir.mktmpdir do |dir|
      open_client(settings: QUIC::Settings.default.with(ca_file: write_ca_file(dir)))
    end

    GC.start
    GC.verify_compaction_references(expand_heap: true, toward: :empty)

    assert_initial_packet(client)
  end

  def test_accept_stream_nonblock_raises_wait_readable_when_empty
    client = QUIC::Connection::Client.new(host: "127.0.0.1", port: 443)
    err = assert_raises(QUIC::Error::WaitReadable) { client.accept_stream_nonblock }
    assert_kind_of IO::WaitReadable, err
  end

  def test_accept_stream_nonblock_returns_queued_stream
    client = QUIC::Connection::Client.new(host: "127.0.0.1", port: 443)
    queue = client.instance_variable_get(:@accept_queue)
    server_stream = build_stream(id: 1, client: client)
    queue.push(server_stream)

    assert_same server_stream, client.accept_stream_nonblock
    # Queue is now drained.
    assert_raises(QUIC::Error::WaitReadable) { client.accept_stream_nonblock }
  end

  def test_accept_stream_with_zero_timeout_returns_nil_when_empty
    client = QUIC::Connection::Client.new(host: "127.0.0.1", port: 443)
    assert_nil client.accept_stream(timeout: 0)
  end

  def test_accept_stream_returns_queued_stream_without_pumping
    client = QUIC::Connection::Client.new(host: "127.0.0.1", port: 443)
    queue = client.instance_variable_get(:@accept_queue)
    server_stream = build_stream(id: 1, client: client)
    queue.push(server_stream)

    # Queue non-empty: returns immediately, no #bind / pump needed.
    assert_same server_stream, client.accept_stream(timeout: nil)
  end
end
