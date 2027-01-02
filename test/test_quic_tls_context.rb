# frozen_string_literal: true

require "test_helper"
require "pathname"

# QUIC::TLSContext.server, and swapping it on an Endpoint. The checks it
# shares with Connection::Server._accept, which builds one inside, are
# covered in test_quic_server.rb; here only what TLSContext.server adds.
class TestQUICTLSContext < Minitest::Test
  include TestCertificates
  include TestEndpointNetwork

  # After Endpoint#tls_context=, a new client meets the new certificate: one
  # trusting only the new CA gets through and one trusting only the old CA
  # is rejected. A connection made before the swap goes on, though nothing
  # references its context's QUIC::TLSContext any more.
  def test_swapped_context_applies_to_new_connections_only
    other = TestCertificates.generate_loopback_credentials(ca_common_name: "quic-ruby second test CA")
    net = endpoint_network(QUIC::TLSContext.server(**server_args))
    old_client = net.connect(alpn: ["h3"], ca_file: loopback_credentials.ca_file)
    net.run_until { old_client.handshake_completed? }

    net.endpoint.tls_context = QUIC::TLSContext.server(
      **server_args(certificate_path: other.certificate_path, private_key_path: other.private_key_path)
    )
    GC.start

    new_client = net.connect(alpn: ["h3"], ca_file: other.ca_file)
    rejected = net.connect(alpn: ["h3"], ca_file: loopback_credentials.ca_file)
    net.run_until { new_client.handshake_completed? && net.error_of(rejected) }
    assert_instance_of QUIC::Error::CertificateVerifyFailed, net.error_of(rejected)

    stream = old_client.open_bidi_stream
    stream.write_nonblock("still on the old certificate", fin: true)
    state = {}
    reply = +""
    net.run_until do
      echo_streams(net.endpoint, state)
      read_to_end(stream, reply)
    end
    assert_equal "still on the old certificate", reply
  end

  def test_server_returns_tls_context
    assert_instance_of QUIC::TLSContext, QUIC::TLSContext.server(**server_args)
  end

  def test_server_accepts_pathname_paths
    context = QUIC::TLSContext.server(
      **server_args(
        certificate_path: Pathname(loopback_credentials.certificate_path),
        private_key_path: Pathname(loopback_credentials.private_key_path)
      )
    )
    assert_instance_of QUIC::TLSContext, context
  end

  # X25519MLKEM768 depends on libcrypto and comes first where there is one;
  # the others are always there.
  def test_key_exchanges_keep_the_classic_groups
    key_exchanges = QUIC::TLSContext.server(**server_args).send(:_key_exchanges)
    assert_predicate key_exchanges, :frozen?
    assert_equal %w[x25519 secp256r1], (key_exchanges - %w[X25519MLKEM768 secp384r1])
    assert_includes [nil, 0], key_exchanges.index("X25519MLKEM768")
  end

  # ._server is for the client's tests, which need servers that accept less.
  def test_internal_server_takes_the_key_exchanges
    key_exchanges = ->(value) { QUIC::TLSContext._server(**server_args, key_exchanges: value).send(:_key_exchanges) }
    assert_equal %w[secp256r1 x25519], key_exchanges.call([:secp256r1, :x25519])
    assert_equal QUIC::TLSContext.server(**server_args).send(:_key_exchanges), key_exchanges.call(nil)

    error = assert_raises(ArgumentError) { key_exchanges.call([]) }
    assert_match(/\Akey_exchanges must be nil or a non-empty Array/, error.message)
    error = assert_raises(ArgumentError) { QUIC::TLSContext._server(**server_args) }
    assert_equal "missing keyword: :key_exchanges", error.message
  end

  # Only .server makes one: an object without a context behind it would be
  # unusable.
  def test_new_and_allocate_raise
    assert_raises(TypeError) { QUIC::TLSContext.new }
    assert_raises(TypeError) { QUIC::TLSContext.allocate }
  end

  def test_server_raises_on_missing_or_unknown_keywords
    error = assert_raises(ArgumentError) { QUIC::TLSContext.server }
    assert_equal "missing keywords: :certificate_path, :private_key_path, :alpn", error.message

    error = assert_raises(ArgumentError) { QUIC::TLSContext.server(**server_args(verify_mode: :none)) }
    assert_equal "unknown keyword: :verify_mode", error.message

    error = assert_raises(ArgumentError) { QUIC::TLSContext.server(**server_args(certificate_path: nil)) }
    assert_equal "certificate_path must not be nil", error.message
  end

  def test_server_raises_on_empty_alpn
    error = assert_raises(ArgumentError) { QUIC::TLSContext.server(**server_args(alpn: [])) }
    assert_equal "alpn must not be empty for a server", error.message
  end

  def test_server_raises_on_oversized_alpn_entry
    error = assert_raises(ArgumentError) { QUIC::TLSContext.server(**server_args(alpn: ["x" * 256])) }
    assert_equal "alpn entry must be 1-255 bytes (got 256)", error.message
  end

  def test_server_raises_on_missing_certificate
    Dir.mktmpdir do |dir|
      path = File.join(dir, "missing.pem")
      error = assert_raises(ArgumentError) { QUIC::TLSContext.server(**server_args(certificate_path: path)) }
      assert_equal "failed to load certificate: #{path}", error.message
    end
  end

  def test_server_raises_on_mismatched_private_key
    Dir.mktmpdir do |dir|
      path = File.join(dir, "other.key")
      File.write(path, OpenSSL::PKey::EC.generate("prime256v1").private_to_pem)
      error = assert_raises(ArgumentError) { QUIC::TLSContext.server(**server_args(private_key_path: path)) }
      assert_equal "private key does not match certificate: #{path}", error.message
    end
  end

  # A context whose construction raised part way (here with the ALPN list
  # copied but no certificate loaded) is released by the GC like a finished
  # one. Drive both through a collection and compaction, then build another.
  def test_contexts_survive_gc
    3.times { QUIC::TLSContext.server(**server_args) }
    Dir.mktmpdir do |dir|
      path = File.join(dir, "missing.pem")
      3.times do
        assert_raises(ArgumentError) { QUIC::TLSContext.server(**server_args(certificate_path: path)) }
      end
    end

    GC.start
    GC.verify_compaction_references(expand_heap: true, toward: :empty)

    assert_instance_of QUIC::TLSContext, QUIC::TLSContext.server(**server_args)
  end

  private

  def server_args(**overrides)
    {
      certificate_path: loopback_credentials.certificate_path,
      private_key_path: loopback_credentials.private_key_path,
      alpn: ["h3"]
    }.merge(overrides)
  end
end
