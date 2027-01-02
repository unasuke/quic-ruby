# frozen_string_literal: true

require "test_helper"
require "objspace"

# QUIC::Endpoint with Clients joined in memory (TestEndpointNetwork), so that
# several clients, dropped packets and forged datagrams fit in one thread.
class TestQUICEndpoint < Minitest::Test
  include TestCertificates
  include TestEndpointNetwork
  include TestPostQuantum
  include TestQlog

  ALPN = ["h3"].freeze
  V2_ONLY = QUIC::Settings.default.with(preferred_versions: [:v2], available_versions: [:v2])
  # The path a Client of TestEndpointNetwork reads packets on.
  CLIENT_PATH = {
    local_sockaddr: TestEndpointNetwork::Network::CLIENT_LOCAL_SOCKADDR,
    remote_sockaddr: TestEndpointNetwork::Network::SERVER_ADDRESS.to_sockaddr
  }.freeze

  def test_new_checks_its_arguments
    error = assert_raises(TypeError) { QUIC::Endpoint.new(local_address: "127.0.0.1", tls_context: tls_context) }
    assert_equal "local_address must be an Addrinfo (got String)", error.message
    assert_raises(TypeError) { QUIC::Endpoint.new(local_address: Addrinfo.udp("127.0.0.1", 0), tls_context: Object.new) }
    error = assert_raises(ArgumentError) do
      QUIC::Endpoint.new(local_address: Addrinfo.udp("127.0.0.1", 0), tls_context: tls_context, max_connections: 0)
    end
    assert_equal "max_connections must be positive (got 0)", error.message
    assert_raises(TypeError) { QUIC::Endpoint.allocate }
  end

  def test_serves_two_clients_at_once
    net = endpoint_network(tls_context)
    a = net.connect(alpn: ALPN, ca_file: loopback_credentials.ca_file)
    b = net.connect(alpn: ALPN, ca_file: loopback_credentials.ca_file)
    net.run_until { a.handshake_completed? && b.handshake_completed? }
    assert_equal 2, net.endpoint.connections.size

    stream_a = a.open_bidi_stream
    stream_a.write_nonblock("from a", fin: true)
    stream_b = b.open_bidi_stream
    stream_b.write_nonblock("from b", fin: true)

    state = {}
    reply_a = +""
    reply_b = +""
    net.run_until do
      echo_streams(net.endpoint, state)
      read_to_end(stream_a, reply_a) && read_to_end(stream_b, reply_b)
    end
    assert_equal "from a", reply_a
    assert_equal "from b", reply_b
  end

  # A failure inside one connection closes that connection only, and is
  # kept as its #error instead of raising from the Endpoint.
  def test_failure_of_one_connection_leaves_the_others_alone
    net = endpoint_network(tls_context)
    failing = net.connect(alpn: ALPN, ca_file: loopback_credentials.ca_file)
    healthy = net.connect(alpn: ALPN, ca_file: loopback_credentials.ca_file)
    net.run_until { failing.handshake_completed? && healthy.handshake_completed? }

    failing_server = net.endpoint.connections.first
    # stream_open then raises FrozenError inside ngtcp2's callback.
    failing_server.instance_variable_set(:@streams, {}.freeze)
    failing.open_bidi_stream.write_nonblock("boom", fin: true)
    stream = healthy.open_bidi_stream
    stream.write_nonblock("still here", fin: true)

    state = {}
    reply = +""
    net.run_until do
      echo_streams(net.endpoint, state)
      read_to_end(stream, reply) && net.error_of(failing)
    end
    assert_equal "still here", reply
    assert_instance_of FrozenError, failing_server.error
    assert_predicate failing_server, :in_closing_period?
    assert_instance_of QUIC::Error::Closed, net.error_of(failing)
    assert_nil net.endpoint.connections.last.error
  end

  def test_answers_unsupported_version_with_version_negotiation
    net = endpoint_network(tls_context)
    client = net.connect(alpn: ALPN, ca_file: loopback_credentials.ca_file)
    initial = client.write_pkt
    initial[1, 4] = [0x1a2a3a4a].pack("N")

    assert_nil net.endpoint.read_pkt(initial, remote: net.address_of(client))
    pkt, to = net.endpoint.write_pkt
    assert_equal net.address_of(client), to
    assert_nil net.endpoint.write_pkt
    assert_empty net.endpoint.connections

    assert_equal 0x80, pkt.getbyte(0) & 0x80 # long header
    assert_equal 0, pkt.byteslice(1, 4).unpack1("N") # Version Negotiation
    dcid, scid, rest = long_header_cids(pkt)
    initial_dcid, initial_scid, = long_header_cids(initial)
    assert_equal initial_scid, dcid
    assert_equal initial_dcid, scid
    grease, *versions = rest.unpack("N*")
    assert_equal 0x0a0a0a0a, grease & 0x0f0f0f0f, "a reserved version comes first"
    # Then preferred_versions, in order: v2, v1.
    assert_equal [0x6b3343cf, 0x00000001], versions
  end

  # v1 is a version ngtcp2 knows, but these Settings do not take it: the
  # client gets Version Negotiation listing only v2, and no connection is
  # made.
  def test_answers_a_version_the_settings_do_not_take_with_version_negotiation
    v2_only = QUIC::Settings.default.with(preferred_versions: [:v2], available_versions: [:v2])
    net = endpoint_network(tls_context, settings: v2_only)
    client = net.connect(alpn: ALPN, ca_file: loopback_credentials.ca_file)
    initial = client.write_pkt
    assert_equal 0x00000001, initial.byteslice(1, 4).unpack1("N")

    assert_nil net.endpoint.read_pkt(initial, remote: net.address_of(client))
    pkt, to = net.endpoint.write_pkt
    assert_equal net.address_of(client), to
    assert_nil net.endpoint.write_pkt
    assert_empty net.endpoint.connections

    assert_equal 0, pkt.byteslice(1, 4).unpack1("N") # Version Negotiation
    dcid, scid, rest = long_header_cids(pkt)
    initial_dcid, initial_scid, = long_header_cids(initial)
    assert_equal initial_scid, dcid
    assert_equal initial_dcid, scid
    assert_equal 8, rest.bytesize, "one reserved version and v2"
    grease, v2 = rest.unpack("N2")
    assert_equal 0x0a0a0a0a, grease & 0x0f0f0f0f
    assert_equal 0x6b3343cf, v2
  end

  def test_client_that_starts_with_v2_needs_no_version_negotiation
    net = endpoint_network(tls_context)
    client = net.connect(alpn: ALPN, ca_file: loopback_credentials.ca_file, version: :v2)
    sent_versions = []
    net.drop = lambda do |pkt, _client|
      sent_versions << pkt.byteslice(1, 4).unpack1("N") if pkt.getbyte(0) & 0x80 != 0
      false
    end
    net.run_until { client.handshake_completed? && net.endpoint.connections.first&.handshake_completed? }

    refute_includes sent_versions, 0, "no Version Negotiation"
    assert_equal :v2, client.negotiated_version
    assert_equal :v2, net.endpoint.connections.first.negotiated_version
  end

  # Incompatible version negotiation: the client gets Version Negotiation
  # for v1, connects again in v2 as the same object, and works.
  def test_client_connects_again_after_version_negotiation
    net = endpoint_network(tls_context, settings: V2_ONLY)
    client = net.connect(alpn: ALPN, ca_file: loopback_credentials.ca_file)
    net.run_until { client.handshake_completed? && net.endpoint.connections.first&.handshake_completed? }

    assert_equal :v2, client.negotiated_version
    assert_equal :v2, net.endpoint.connections.first.negotiated_version
    # What the new connection's handshake settled, on its path.
    assert_equal "h3", client.alpn_protocol
    assert_equal "TLS_AES_128_GCM_SHA256", client.cipher_suite
    assert_equal Network::SERVER_ADDRESS.to_sockaddr, client.remote_address.to_sockaddr
    assert_equal "after VN", echo(net, client, "after VN")
  end

  def test_client_falls_back_to_v1_after_version_negotiation
    v1_only = QUIC::Settings.default.with(preferred_versions: [:v1], available_versions: [:v1])
    net = endpoint_network(tls_context, settings: v1_only)
    client = net.connect(alpn: ALPN, ca_file: loopback_credentials.ca_file, version: :v2)
    net.run_until { client.handshake_completed? && net.endpoint.connections.first&.handshake_completed? }

    assert_equal :v1, client.negotiated_version
    assert_equal "on v1", echo(net, client, "on v1")
  end

  def test_client_without_a_version_in_common_raises_version_negotiation
    v1_only = QUIC::Settings.default.with(preferred_versions: [:v1], available_versions: [:v1])
    net = endpoint_network(tls_context, settings: v1_only)
    client = net.connect(
      alpn: ALPN, ca_file: loopback_credentials.ca_file,
      version: :v2, preferred_versions: [:v2], available_versions: [:v2]
    )
    net.run_until { net.error_of(client) }

    error = net.error_of(client)
    assert_instance_of QUIC::Error::VersionNegotiation, error
    # A reserved version, then the Endpoint's preferred_versions.
    assert_match(/\Ano QUIC version in common with the server \(offered: 0x\ha\ha\ha\ha, 0x00000001\)\z/, error.message)
    assert_equal(-222, error.code) # NGTCP2_ERR_RECV_VERSION_NEGOTIATION
    assert_empty net.endpoint.connections
  end

  # A packet can offer more versions than the message lists.
  def test_version_negotiation_error_lists_the_first_eight_versions
    client = QUIC::Connection::Client.new(
      host: "127.0.0.1", port: 4433,
      settings: QUIC::Settings.default.with(alpn: ALPN, preferred_versions: [:v1], available_versions: [:v1])
    )
    offered = (1..9).map { |i| 0x0a0a0a0a | (i << 4) }
    error = assert_raises(QUIC::Error::VersionNegotiation) do
      client.read_pkt(version_negotiation_for(client.write_pkt, offered), **CLIENT_PATH)
    end
    listed = offered.first(8).map { |v| format("0x%08x", v) }.join(", ")
    assert_equal "no QUIC version in common with the server (offered: #{listed}, ...)", error.message
  end

  # A client that has connected again ignores another Version Negotiation
  # (RFC 9368 section 4), even one that leaves it no version: ngtcp2 knows
  # it reconnected only because original_version differs from the version
  # it started with. The packet comes before the server's first Initial,
  # which would get it ignored for another reason, and does not list the
  # original version, which would too.
  def test_client_ignores_a_second_version_negotiation
    net = endpoint_network(tls_context, settings: V2_ONLY)
    client = net.connect(alpn: ALPN, ca_file: loopback_credentials.ca_file)
    remote = net.address_of(client)

    assert_nil net.endpoint.read_pkt(client.write_pkt, remote: remote)
    vn, = net.endpoint.write_pkt
    assert_nil client.read_pkt(vn, **CLIENT_PATH)
    second = client.write_pkt
    assert_equal 0x6b3343cf, second.byteslice(1, 4).unpack1("N")

    assert_nil client.read_pkt(version_negotiation_for(second, [0x1a2a3a4a]), **CLIENT_PATH)

    net.endpoint.read_pkt(second, remote: remote)
    net.run_until { client.handshake_completed? }
    assert_equal :v2, client.negotiated_version
  end

  # One qlog file per ngtcp2_conn: the first one, named after the first
  # Initial's SCID, is closed when the client connects again, and holds the
  # Version Negotiation but no CONNECTION_CLOSE.
  def test_client_that_connects_again_leaves_two_qlog_files
    without_gc do
      Dir.mktmpdir do |dir|
        net = endpoint_network(tls_context, settings: V2_ONLY)
        client = net.connect(alpn: ALPN, ca_file: loopback_credentials.ca_file, qlog_dir: dir)
        first_path = client.qlog_path
        first = client.write_pkt
        _, first_scid, = long_header_cids(first)
        net.endpoint.read_pkt(first, remote: net.address_of(client))
        net.run_until { client.handshake_completed? }

        files = Dir.children(dir).sort
        assert_equal 2, files.size
        old = File.join(dir, "#{first_scid.unpack1("H*")}.sqlog")
        assert_includes files, File.basename(old)
        assert_qlog_closed(old, connection_close: false)
        assert_includes File.binread(old), %("packet_type":"version_negotiation")
        # #qlog_path names the new connection's file.
        assert_equal old, first_path
        assert_equal File.join(dir, (files - [File.basename(old)]).first), client.qlog_path
      end
    end
  end

  def test_new_checks_the_version_settings_and_qlog_max_bytes
    {
      {version: :v3} => "version must be :v1 or :v2 (got :v3)",
      {preferred_versions: :v2} => "preferred_versions must be a non-empty Array of :v1 and :v2 (got :v2)",
      {available_versions: [:v1, :v1]} => "available_versions lists :v1 more than once",
      {qlog_max_bytes: 0} => "qlog_max_bytes must be a positive Integer or nil (got 0)"
    }.each do |fields, message|
      error = assert_raises(ArgumentError) do
        QUIC::Endpoint.new(
          local_address: Addrinfo.udp("127.0.0.1", 0), tls_context: tls_context,
          settings: QUIC::Settings.default.with(**fields)
        )
      end
      assert_equal message, error.message
    end
  end

  # The Endpoint forgets a connection whose CONNECTION_CLOSE never reached
  # the client. The client's next packet goes to a CID no longer in the
  # table, and the Stateless Reset that answers it is one the client
  # accepts.
  def test_client_accepts_stateless_reset_for_a_forgotten_connection
    net = endpoint_network(tls_context)
    client = net.connect(alpn: ALPN, ca_file: loopback_credentials.ca_file)
    net.run_until { client.handshake_completed? && net.endpoint.connections.first&.handshake_completed? }

    server = net.endpoint.connections.first
    net.drop = ->(_pkt, _client) { true }
    server.close
    closed = []
    net.run_until { closed.concat(net.endpoint.take_closed).include?(server) }
    assert_empty net.endpoint.connections

    net.drop = nil
    client.open_bidi_stream.write_nonblock("anyone there?", fin: true)
    net.run_until { net.error_of(client) }
    assert_instance_of QUIC::Error::Closed, net.error_of(client)
    assert_predicate client, :in_draining_period?
  end

  def test_closed_connections_come_out_of_take_closed
    net = endpoint_network(tls_context)
    client = net.connect(alpn: ALPN, ca_file: loopback_credentials.ca_file)
    net.run_until { client.handshake_completed? && net.endpoint.connections.first&.handshake_completed? }
    server = net.endpoint.connections.first
    assert_empty net.endpoint.take_closed

    server.close(error_code: 0x100, reason: "bye")
    assert_predicate server, :in_closing_period?
    assert_nil server.close # already closing
    closed = []
    net.run_until { closed.concat(net.endpoint.take_closed).any? }
    assert_equal [server], closed
    assert_empty net.endpoint.take_closed
    assert_empty net.endpoint.connections
    assert_nil server.error
    assert_nil server.close # no longer in the table
    # The client saw the CONNECTION_CLOSE.
    assert_instance_of QUIC::Error::Closed, net.error_of(client)
  end

  def test_refuses_connections_beyond_max_connections
    net = endpoint_network(tls_context, max_connections: 1)
    first = net.connect(alpn: ALPN, ca_file: loopback_credentials.ca_file)
    net.run_until { first.handshake_completed? }
    second = net.connect(alpn: ALPN, ca_file: loopback_credentials.ca_file)
    net.run_until { net.error_of(second) }
    assert_instance_of QUIC::Error::Closed, net.error_of(second)
    assert_equal 1, net.endpoint.connections.size
  end

  def test_refuses_new_connections_after_stop_accepting
    net = endpoint_network(tls_context)
    net.endpoint.stop_accepting
    client = net.connect(alpn: ALPN, ca_file: loopback_credentials.ca_file)
    net.run_until { net.error_of(client) }
    assert_instance_of QUIC::Error::Closed, net.error_of(client)
    assert_empty net.endpoint.connections
  end

  # A handshake that fails on the first datagram (here: no common ALPN) sends
  # its CONNECTION_CLOSE and leaves nothing behind.
  def test_failed_handshake_leaves_no_connection
    net = endpoint_network(tls_context)
    client = net.connect(alpn: ["other"], ca_file: loopback_credentials.ca_file, key_exchanges: [:x25519])
    net.run_until { net.error_of(client) }
    assert_empty net.endpoint.connections
    assert_empty net.endpoint.take_closed
  end

  # With an X25519MLKEM768 key share the ClientHello takes two datagrams. The
  # connection is in the table when the second one fails it, and leaves it
  # like any other: after the closing period, through #take_closed.
  def test_handshake_failed_by_the_second_datagram_leaves_through_take_closed
    require_x25519mlkem768
    without_gc do
      Dir.mktmpdir do |dir|
        # The closing period is three times the PTO, which starts from
        # initial_rtt.
        settings = QUIC::Settings.default.with(qlog_dir: dir, initial_rtt: 10_000_000)
        net = endpoint_network(tls_context, settings: settings)
        client = net.connect(
          alpn: ["other"], ca_file: loopback_credentials.ca_file, key_exchanges: [:x25519mlkem768, :x25519]
        )
        net.run_until { net.error_of(client) }

        closed = []
        net.run_until { closed.concat(net.endpoint.take_closed).any? }
        assert_equal [120], closed.map { |conn| conn.error.tls_alert } # no_application_protocol
        assert_empty net.endpoint.connections
        assert_empty net.endpoint.take_closed
        assert_qlog_closed(closed.first.qlog_path)
      end
    end
  end

  def test_read_pkt_requires_an_inet_sockaddr
    endpoint = endpoint_network(tls_context).endpoint
    good = Addrinfo.udp("127.0.0.1", 50_000).to_sockaddr
    ["x".b * 256, "".b, Addrinfo.unix("/tmp/quic.sock").to_sockaddr].each do |bad|
      error = assert_raises(ArgumentError) { endpoint.read_pkt("\x40".b, remote: bad) }
      assert_equal "remote must be an AF_INET or AF_INET6 sockaddr (Addrinfo#to_sockaddr)", error.message
      error = assert_raises(ArgumentError) { endpoint.read_pkt("\x40".b, remote: good, local: bad) }
      assert_equal "local must be an AF_INET or AF_INET6 sockaddr (Addrinfo#to_sockaddr)", error.message
    end
    assert_nil endpoint.read_pkt("\x40".b, remote: Addrinfo.udp("::1", 50_000).to_sockaddr)
  end

  # The Endpoint's own answers wait for #write_pkt in a queue of bounded
  # length, so a flood read faster than it is answered loses the excess
  # instead of taking memory without bound.
  def test_drops_answers_beyond_the_queue_limit
    net = endpoint_network(tls_context)
    client = net.connect(alpn: ALPN, ca_file: loopback_credentials.ca_file)
    packet = client.write_pkt
    packet[1, 4] = [0x1a2a3a4a].pack("N")
    1100.times { assert_nil net.endpoint.read_pkt(packet, remote: net.address_of(client)) }

    answers = 0
    answers += 1 while net.endpoint.write_pkt
    assert_equal 1024, answers
  end

  def test_new_raises_on_qlog_dir_that_is_not_a_writable_directory
    Dir.mktmpdir do |dir|
      missing = File.join(dir, "missing")
      error = assert_raises(ArgumentError) do
        QUIC::Endpoint.new(
          local_address: Addrinfo.udp("127.0.0.1", 0), tls_context: tls_context,
          settings: QUIC::Settings.default.with(qlog_dir: missing)
        )
      end
      assert_equal "qlog_dir is not a writable directory: #{missing}", error.message
    end
  end

  def test_qlog_dir_gets_a_file_per_connection
    Dir.mktmpdir do |dir|
      net = endpoint_network(tls_context, settings: QUIC::Settings.default.with(qlog_dir: dir))
      a = net.connect(alpn: ALPN, ca_file: loopback_credentials.ca_file)
      b = net.connect(alpn: ALPN, ca_file: loopback_credentials.ca_file)
      net.run_until { a.handshake_completed? && b.handshake_completed? }

      files = Dir.children(dir)
      assert_equal 2, files.size
      files.each { |name| assert_match(/\A\h{16}\.sqlog\z/, name) }
    end
  end

  # #flush_qlog leaves the qlog file of a live connection, the Endpoint's
  # and the Client's alike, holding whole records only.
  def test_flush_qlog_of_a_live_connection
    Dir.mktmpdir do |dir|
      server_dir = File.join(dir, "server").tap { |path| Dir.mkdir(path) }
      net = endpoint_network(tls_context, settings: QUIC::Settings.default.with(qlog_dir: server_dir))
      client = net.connect(alpn: ALPN, ca_file: loopback_credentials.ca_file, qlog_dir: dir)
      net.run_until { client.handshake_completed? && net.endpoint.connections.first&.handshake_completed? }
      server = net.endpoint.connections.first

      [server, client].each do |conn|
        conn.flush_qlog
        assert_qlog_records(conn.qlog_path)
        size = File.size(conn.qlog_path)
        conn.flush_qlog
        assert_equal size, File.size(conn.qlog_path)
      end
    end
  end

  # A qlog file that cannot be opened when a connection is made costs that
  # connection its qlog, nothing more.
  def test_connection_goes_on_without_its_qlog_file
    Dir.mktmpdir do |dir|
      qlog_dir = File.join(dir, "qlog")
      Dir.mkdir(qlog_dir)
      net = endpoint_network(tls_context, settings: QUIC::Settings.default.with(qlog_dir: qlog_dir))
      Dir.rmdir(qlog_dir)

      client = net.connect(alpn: ALPN, ca_file: loopback_credentials.ca_file)
      net.run_until { client.handshake_completed? }
      assert_equal 1, net.endpoint.connections.size
      assert_nil net.endpoint.connections.first.qlog_path
      refute Dir.exist?(qlog_dir)
    end
  end

  # A connection the peer closed is done with its qlog file by the time
  # #take_closed hands it out, without waiting for GC.
  def test_qlog_file_is_closed_when_the_connection_leaves_the_table
    without_gc do
      Dir.mktmpdir do |dir|
        net = endpoint_network(tls_context, settings: QUIC::Settings.default.with(qlog_dir: dir))
        client = net.connect(alpn: ALPN, ca_file: loopback_credentials.ca_file)
        net.run_until { client.handshake_completed? && net.endpoint.connections.first&.handshake_completed? }
        server = net.endpoint.connections.first

        net.close_client(client)
        closed = []
        net.run_until { closed.concat(net.endpoint.take_closed).include?(server) }
        # Only the Endpoint's connections write qlog here.
        assert_qlog_closed(File.join(dir, Dir.children(dir).first))
      end
    end
  end

  # A connection whose handshake fails on the first datagram never joins the
  # table, and nothing refers to it afterwards; its qlog file is closed all
  # the same.
  def test_qlog_file_of_a_failed_handshake_is_closed
    without_gc do
      Dir.mktmpdir do |dir|
        net = endpoint_network(tls_context, settings: QUIC::Settings.default.with(qlog_dir: dir))
        client = net.connect(alpn: ["other"], ca_file: loopback_credentials.ca_file, key_exchanges: [:x25519])
        net.run_until { net.error_of(client) }
        assert_empty net.endpoint.connections
        assert_qlog_closed(File.join(dir, Dir.children(dir).first))
      end
    end
  end

  # qlog_max_bytes stops a qlog file at the first record that does not fit:
  # the file ends with a whole record, within the limit and less than one
  # record (4096 bytes at most) short of it, and is closed while the
  # connection goes on. Under the limit, records would only wait in the 16
  # KiB buffer, so 64 KiB of echo makes sure both ends log past it.
  def test_qlog_stops_at_qlog_max_bytes
    without_gc do
      Dir.mktmpdir do |dir|
        limit = 8192
        server_dir = File.join(dir, "server").tap { |path| Dir.mkdir(path) }
        net = endpoint_network(tls_context, settings: QUIC::Settings.default.with(qlog_dir: server_dir, qlog_max_bytes: limit))
        client = net.connect(alpn: ALPN, ca_file: loopback_credentials.ca_file, qlog_dir: dir, qlog_max_bytes: limit)
        net.run_until { client.handshake_completed? && net.endpoint.connections.first&.handshake_completed? }
        server = net.endpoint.connections.first
        payload = "a" * 65_536
        assert_equal payload, echo(net, client, payload)

        sizes = [server, client].map do |conn|
          assert_qlog_closed(conn.qlog_path, connection_close: false)
          size = File.size(conn.qlog_path)
          assert_operator size, :<=, limit
          assert_operator size, :>, limit - 4096
          assert_qlog_records(conn.qlog_path)
          size
        end

        assert_equal "more", echo(net, client, "more")
        [server, client].each(&:flush_qlog)
        assert_equal sizes, [server, client].map { |conn| File.size(conn.qlog_path) }
      end
    end
  end

  # Not even the header record fits: the file stays empty, and #qlog_path
  # still names it. Flushed first, since records under the limit would only
  # wait in the buffer, and the flush would write them out.
  def test_qlog_max_bytes_below_the_header_leaves_an_empty_file
    without_gc do
      Dir.mktmpdir do |dir|
        server_dir = File.join(dir, "server").tap { |path| Dir.mkdir(path) }
        net = endpoint_network(tls_context, settings: QUIC::Settings.default.with(qlog_dir: server_dir, qlog_max_bytes: 1))
        client = net.connect(alpn: ALPN, ca_file: loopback_credentials.ca_file, qlog_dir: dir, qlog_max_bytes: 1)
        net.run_until { client.handshake_completed? && net.endpoint.connections.first&.handshake_completed? }
        server = net.endpoint.connections.first

        [[server, server_dir], [client, dir]].each do |conn, conn_dir|
          conn.flush_qlog
          assert_equal File.join(conn_dir, Dir.children(conn_dir).grep(/\.sqlog\z/).first), conn.qlog_path
          assert_equal 0, File.size(conn.qlog_path)
        end
      end
    end
  end

  # Each file counts from 0. The first file, closed at Version Negotiation,
  # ends at about 1.9 KB when the client sends one datagram before it, as with
  # X25519 alone (its header alone is about 230 bytes), so if both
  # files shared one count, the second would not have room for its header
  # under 2048 bytes; the test checks that this holds. Counted on its own,
  # the second file reaches its own limit and is closed while the
  # connection goes on.
  def test_qlog_max_bytes_counts_each_file_after_version_negotiation
    without_gc do
      Dir.mktmpdir do |dir|
        limit = 2048
        net = endpoint_network(tls_context, settings: V2_ONLY)
        client = net.connect(
          alpn: ALPN, ca_file: loopback_credentials.ca_file, qlog_dir: dir, qlog_max_bytes: limit,
          key_exchanges: [:x25519]
        )
        first_path = client.qlog_path
        net.run_until { client.handshake_completed? }
        assert_equal "after VN", echo(net, client, "after VN")

        refute_equal first_path, client.qlog_path
        [first_path, client.qlog_path].each do |path|
          assert_qlog_closed(path, connection_close: false)
          assert_operator File.size(path), :<=, limit
          assert_qlog_records(path)
        end
        # What a shared count would have left could not take the second
        # file's header, which it nonetheless holds.
        second_header = File.binread(client.qlog_path).split("\x1e")[1].bytesize + 1
        assert_operator File.size(first_path) + second_header, :>, limit
      end
    end
  end

  # A write that fails stops the connection's qlog, which then ends with the
  # last record written in full, and the connection goes on without it. A
  # child process under RLIMIT_FSIZE makes write(2) write short at the limit
  # and then fail with EFBIG.
  def test_qlog_ends_with_a_whole_record_after_a_failed_write
    skip "needs fork" unless Process.respond_to?(:fork)
    skip "needs RLIMIT_FSIZE" unless defined?(Process::RLIMIT_FSIZE)

    limit = 20_000
    Dir.mktmpdir do |dir|
      # Before the fork: loopback_credentials writes its files the first time
      # it is called, which would count against the child's limit.
      context = tls_context
      ca_file = loopback_credentials.ca_file
      reader, writer = IO.pipe
      pid = fork do
        reader.close
        writer.write(qlog_write_failure_child(context, ca_file, dir, limit))
        writer.close
        exit!(0)
      rescue Exception => e # standard:disable Lint/RescueException
        writer.write("#{e.class}: #{e.message}")
        exit!(1)
      end
      writer.close
      _, status = Process.wait2(pid)
      message = reader.read
      reader.close
      assert status.success?, message
      assert_empty message

      files = Dir.children(dir)
      assert_equal 1, files.size
      path = File.join(dir, files.first)
      # The first write-out is all that fits in the buffer, which may be up
      # to one record (4096 bytes) short of QUIC_QLOG_BUFLEN; it stays.
      assert_operator File.size(path), :>, 16_384 - 4_096
      assert_operator File.size(path), :<=, limit
      assert_qlog_records(path)
    end
  end

  def test_endpoint_drops_what_it_cannot_parse
    endpoint = endpoint_network(tls_context).endpoint
    remote = Addrinfo.udp("127.0.0.1", 50_000).to_sockaddr
    assert_nil endpoint.read_pkt("".b, remote: remote)
    # Too short to answer with a Stateless Reset.
    assert_nil endpoint.read_pkt("\x40".b + "\x00".b * 10, remote: remote)
    assert_nil endpoint.write_pkt
  end

  # The CID table holds Connection::Server objects and follows them through
  # compaction.
  def test_survives_gc_compaction
    net = endpoint_network(tls_context)
    client = net.connect(alpn: ALPN, ca_file: loopback_credentials.ca_file)
    net.run_until { client.handshake_completed? }

    GC.start
    GC.verify_compaction_references(expand_heap: true, toward: :empty)

    stream = client.open_bidi_stream
    stream.write_nonblock("after compaction", fin: true)
    state = {}
    reply = +""
    net.run_until do
      echo_streams(net.endpoint, state)
      read_to_end(stream, reply)
    end
    assert_equal "after compaction", reply
  end

  # The send buffer holds what was written until the peer acknowledges it,
  # and no longer.
  def test_acked_stream_data_is_released
    net = endpoint_network(tls_context)
    client = net.connect(alpn: ALPN, ca_file: loopback_credentials.ca_file)
    net.run_until { client.handshake_completed? }

    stream = client.open_bidi_stream
    before = ObjectSpace.memsize_of(stream)
    assert_equal 10_000, stream.write_nonblock("a" * 10_000, fin: true)
    assert_operator ObjectSpace.memsize_of(stream), :>=, before + 10_000

    state = {}
    reply = +""
    net.run_until do
      echo_streams(net.endpoint, state)
      read_to_end(stream, reply) && ObjectSpace.memsize_of(stream) == before
    end
    assert_equal "a" * 10_000, reply
  end

  # ngtcp2 keeps a pointer into the bytes it was given until they are
  # acknowledged, and retransmits from it. Lose the packet that carried them,
  # compact, then let other Strings take the slots compaction freed: what
  # arrives must still be what was written.
  def test_stream_data_resent_after_gc_compaction_is_intact
    probe = ObjectSpace.dump(("x" * 500).b)
    skip "a 500-byte String is not embedded on this Ruby" unless probe.include?('"embedded":true')

    net = endpoint_network(tls_context)
    client = net.connect(alpn: ALPN, ca_file: loopback_credentials.ca_file)
    net.run_until { client.handshake_completed? }

    dropped = 0
    net.drop = ->(_pkt, _client) {
      dropped += 1
      true
    }
    payload = (0...500).map { |i| (i % 251).chr }.join.b
    server = net.endpoint.connections.first
    assert_equal 500, server.open_bidi_stream.write_nonblock(payload, fin: true)
    net.run_until { dropped >= 1 }

    GC.verify_compaction_references(expand_heap: true, toward: :empty)
    filler = Array.new(20_000) { "\xEE".b * 500 }

    net.drop = nil
    stream = nil
    reply = +""
    net.run_until do
      stream ||= begin
        client.accept_stream_nonblock
      rescue QUIC::Error::WaitReadable
        nil
      end
      stream && read_to_end(stream, reply)
    end
    assert_equal payload, reply
    assert_equal 20_000, filler.size
  end

  # A stream's callbacks reach its QUIC::Stream through ngtcp2's
  # stream_user_data and the back-reference in it, which has to follow the
  # Stream when compaction moves it. Nothing here holds the client's Stream
  # across the compaction, since a reference from the stack would pin it.
  def test_stream_receives_data_after_gc_compaction
    net = endpoint_network(tls_context)
    client = net.connect(alpn: ALPN, ca_file: loopback_credentials.ca_file)
    net.run_until { client.handshake_completed? }

    id = client.open_bidi_stream.tap { |s| s.write_nonblock("ping") }.id
    server = net.endpoint.connections.first
    server_stream = nil
    received = +""
    net.run_until do
      server_stream ||= begin
        server.accept_stream_nonblock
      rescue QUIC::Error::WaitReadable
        nil
      end
      server_stream && (read_to_end(server_stream, received) || received) == "ping"
    end

    GC.verify_compaction_references(expand_heap: true, toward: :empty)

    server_stream.write_nonblock("pong", fin: true)
    stream = client.instance_variable_get(:@streams).fetch(id)
    reply = +""
    net.run_until { read_to_end(stream, reply) }
    assert_equal "pong", reply
  end

  # The connection's flow control window is shared by its streams: what one
  # stream has queued and not sent leaves that much less for the others.
  def test_queued_bytes_of_every_stream_count_against_the_connection_window
    net = endpoint_network(tls_context, transport_params: QUIC::TransportParams.default.with(initial_max_data: 1_000))
    client = net.connect(alpn: ALPN, ca_file: loopback_credentials.ca_file)
    net.run_until { client.handshake_completed? }

    assert_equal 1_000, client.open_bidi_stream.write_nonblock("a" * 2_000)
    assert_raises(QUIC::Error::WaitWritable) { client.open_bidi_stream.write_nonblock("b") }
  end

  # What a reset stream had queued goes back to the connection's window at
  # once, not at the next #write_pkt.
  def test_reset_returns_its_queued_bytes_to_the_connection_window
    net = endpoint_network(tls_context, transport_params: QUIC::TransportParams.default.with(initial_max_data: 1_000))
    client = net.connect(alpn: ALPN, ca_file: loopback_credentials.ca_file)
    net.run_until { client.handshake_completed? }

    stream = client.open_bidi_stream
    assert_equal 1_000, stream.write_nonblock("a" * 1_000)
    stream.reset
    assert_equal 1, client.open_bidi_stream.write_nonblock("b")
  end

  # remote_address is the peer of each end's path, from the Endpoint's
  # first Initial on.
  def test_remote_address_is_the_peer_of_the_path
    net = endpoint_network(tls_context)
    client = net.connect(alpn: ALPN, ca_file: loopback_credentials.ca_file)
    server = net.endpoint.read_pkt(client.write_pkt, remote: net.address_of(client))
    assert_instance_of QUIC::Connection::Server, server
    refute_predicate server, :handshake_completed?
    assert_equal net.address_of(client), server.remote_address.to_sockaddr

    net.run_until { client.handshake_completed? && server.handshake_completed? }
    assert_equal net.address_of(client), server.remote_address.to_sockaddr
    # Addrinfo has no ==, so compare what they hold.
    assert_equal Network::SERVER_ADDRESS.to_sockaddr, client.remote_address.to_sockaddr
  end

  # The server settles both on the first ClientHello, the client on the
  # server's first flight. The server prefers its own order of cipher
  # suites, whose first is AES-128-GCM.
  def test_alpn_protocol_and_cipher_suite
    net = endpoint_network(tls_context)
    client = net.connect(alpn: ALPN, ca_file: loopback_credentials.ca_file, key_exchanges: [:x25519])
    server = net.endpoint.read_pkt(client.write_pkt, remote: net.address_of(client))
    refute_predicate server, :handshake_completed?
    assert_equal "h3", server.alpn_protocol
    assert_equal "TLS_AES_128_GCM_SHA256", server.cipher_suite
    assert_nil client.alpn_protocol
    assert_nil client.cipher_suite

    net.run_until { client.handshake_completed? && server.handshake_completed? }
    [client, server].each do |conn|
      alpn = conn.alpn_protocol
      assert_equal "h3", alpn
      assert_equal Encoding::ASCII_8BIT, alpn.encoding
      assert_predicate alpn, :frozen?

      cipher = conn.cipher_suite
      assert_equal "TLS_AES_128_GCM_SHA256", cipher
      assert_equal Encoding::US_ASCII, cipher.encoding
      assert_predicate cipher, :frozen?
      assert_same cipher, conn.cipher_suite
    end
  end

  # A server knows neither before it has the whole ClientHello, which takes
  # two datagrams with an X25519MLKEM768 key share.
  def test_alpn_protocol_and_cipher_suite_are_nil_after_half_a_client_hello
    require_x25519mlkem768
    net = endpoint_network(tls_context)
    client = net.connect(
      alpn: ALPN, ca_file: loopback_credentials.ca_file, key_exchanges: [:x25519mlkem768, :x25519]
    )
    server = net.endpoint.read_pkt(client.write_pkt, remote: net.address_of(client))
    assert_nil server.alpn_protocol
    assert_nil server.cipher_suite

    assert_same server, net.endpoint.read_pkt(client.write_pkt, remote: net.address_of(client))
    assert_equal "h3", server.alpn_protocol
    assert_equal "TLS_AES_128_GCM_SHA256", server.cipher_suite
  end

  # A NAT rebinding: the client's packets start coming from a new port.
  # ngtcp2 moves the connection to the new path as soon as a non-probing
  # packet arrives on it, before validating it; it would move back if the
  # validation failed, which on this lossless network it does not.
  def test_remote_address_follows_a_rebound_client
    net = endpoint_network(tls_context)
    client = net.connect(alpn: ALPN, ca_file: loopback_credentials.ca_file)
    net.run_until { client.handshake_completed? && net.endpoint.connections.first&.handshake_completed? }
    server = net.endpoint.connections.first
    assert_equal "before", echo(net, client, "before")
    # Nothing left of the handshake to arrive on the old path.
    net.settle
    old_address = net.address_of(client)
    assert_equal old_address, server.remote_address.to_sockaddr

    new_address = net.rebind(client)
    refute_equal old_address, new_address
    stream = client.open_bidi_stream
    stream.write_nonblock("after", fin: true)
    net.endpoint.read_pkt(client.write_pkt, remote: new_address)
    assert_equal new_address, server.remote_address.to_sockaddr

    # The echo, and the PATH_CHALLENGE / PATH_RESPONSE exchanges, which
    # need no timer when nothing is lost. This shows the path is not moved
    # back; it cannot see the validation itself.
    state = {}
    reply = +""
    net.run_until do
      echo_streams(net.endpoint, state)
      read_to_end(stream, reply)
    end
    net.settle
    assert_equal "after", reply
    assert_equal new_address, server.remote_address.to_sockaddr
  end

  # A connection that left the table still answers with what it had.
  def test_connection_information_is_kept_after_the_connection_closes
    net = endpoint_network(tls_context)
    client = net.connect(alpn: ALPN, ca_file: loopback_credentials.ca_file)
    net.run_until { client.handshake_completed? && net.endpoint.connections.first&.handshake_completed? }
    server = net.endpoint.connections.first
    address = net.address_of(client)
    assert_equal address, server.remote_address.to_sockaddr

    net.close_client(client)
    closed = []
    net.run_until { closed.concat(net.endpoint.take_closed).include?(server) }
    assert_equal address, server.remote_address.to_sockaddr
    assert_equal "h3", server.alpn_protocol
    assert_equal "TLS_AES_128_GCM_SHA256", server.cipher_suite
    assert_equal Network::SERVER_ADDRESS.to_sockaddr, client.remote_address.to_sockaddr
  end

  private

  def tls_context
    QUIC::TLSContext.server(
      certificate_path: loopback_credentials.certificate_path,
      private_key_path: loopback_credentials.private_key_path,
      alpn: ALPN
    )
  end

  # The child of test_qlog_ends_with_a_whole_record_after_a_failed_write:
  # under a file size limit of limit bytes, send 1 MiB from a Client without
  # qlog to an Endpoint writing qlog into dir, enough for the qlog to pass
  # the limit (STREAM frames are logged without their data). Writes no file
  # but the qlog. Returns what went wrong, or "".
  def qlog_write_failure_child(context, ca_file, dir, limit)
    trap("XFSZ", "IGNORE")
    Process.setrlimit(:FSIZE, limit)
    net = endpoint_network(context, settings: QUIC::Settings.default.with(qlog_dir: dir))
    client = net.connect(alpn: ALPN, ca_file: ca_file)
    net.run_until { client.handshake_completed? && net.endpoint.connections.first&.handshake_completed? }
    server = net.endpoint.connections.first
    path = server.qlog_path

    payload = "a" * (1024 * 1024)
    stream = client.open_bidi_stream
    sent = 0
    server_stream = nil
    received = +""
    net.run_until do
      if sent < payload.bytesize
        begin
          # fin goes out only with the write that takes the rest.
          sent += stream.write_nonblock(payload.byteslice(sent..), fin: true)
        rescue QUIC::Error::WaitWritable
          nil
        end
      end
      server_stream ||= begin
        server.accept_stream_nonblock
      rescue QUIC::Error::WaitReadable
        nil
      end
      server_stream && read_to_end(server_stream, received)
    end

    return "client raised #{net.error_of(client).inspect}" if net.error_of(client)
    return "server closed with #{server.error.inspect}" if server.error
    return "the server received #{received.bytesize} bytes" unless received == payload
    return "qlog_path went from #{path.inspect} to #{server.qlog_path.inspect}" unless server.qlog_path == path && path

    ""
  end

  # Send payload on a new stream of client and return what the Endpoint's
  # connection echoed.
  def echo(net, client, payload)
    stream = client.open_bidi_stream
    stream.write_nonblock(payload, fin: true)
    state = {}
    reply = +""
    net.run_until do
      echo_streams(net.endpoint, state)
      read_to_end(stream, reply)
    end
    reply
  end

  # A Version Negotiation packet answering initial, offering versions, as a
  # server would send it: the CIDs swapped.
  def version_negotiation_for(initial, versions)
    dcid, scid, = long_header_cids(initial)
    [0x80, 0, scid.bytesize].pack("CNC") + scid + [dcid.bytesize].pack("C") + dcid + versions.pack("N*")
  end

  # The DCID and SCID of a long header packet, and what follows them.
  def long_header_cids(pkt)
    dcid_len = pkt.getbyte(5)
    dcid = pkt.byteslice(6, dcid_len)
    scid_len = pkt.getbyte(6 + dcid_len)
    scid = pkt.byteslice(7 + dcid_len, scid_len)
    [dcid, scid, pkt.byteslice(7 + dcid_len + scid_len..)]
  end
end
