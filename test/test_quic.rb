# frozen_string_literal: true

require "test_helper"
require "objspace"

class TestQUIC < Minitest::Test
  include TestStreams

  def test_that_it_has_a_version_number
    refute_nil ::QUIC::VERSION
  end

  # libcrypto comes from the host, so which of the two this reports depends on
  # where the extension was built. picotls's OpenSSL backend supports both.
  def test_library_versions_reports_host_libcrypto
    versions = QUIC.library_versions
    assert_kind_of String, versions[:ngtcp2]
    assert_match(/\A(OpenSSL|LibreSSL)\b/, versions[:openssl])
  end

  # picotls has no version macro and no releases, so extconf.rb bakes in the
  # commit it built against.
  def test_library_versions_reports_picotls_commit
    assert_match(/\A[0-9a-f]{40}\z/, QUIC.library_versions[:picotls])
  end

  # The statically linked ngtcp2 and picotls stay hidden. Besides the Init
  # function Ruby calls, quic.so exports only the entry point of the C
  # function table other extensions use (quic/ext.h).
  def test_exports_only_init_and_ext_api
    skip "checked with GNU nm on Linux only" unless RUBY_PLATFORM.include?("linux")
    so = $LOADED_FEATURES.find { |path| path.end_with?("/quic/quic.so") }
    begin
      output = IO.popen(["nm", "-D", "--defined-only", so], err: File::NULL, &:read)
    rescue Errno::ENOENT
      skip "nm is not installed"
    end
    symbols = output.lines.map { |line| line.split.last }
    assert_equal %w[Init_quic quic_ext_get_api], symbols.sort
  end

  def test_ext_include_dir_holds_the_header
    assert File.file?(File.join(QUIC::EXT_INCLUDE_DIR, "quic", "ext.h"))
  end

  def test_transport_params_default_returns_data_instance
    tp = QUIC::TransportParams.default
    assert_kind_of QUIC::TransportParams, tp
    assert_kind_of Data, tp
    assert_equal 1_048_576, tp.initial_max_data
    assert_equal 100, tp.initial_max_streams_bidi
    assert_equal 30_000_000_000, tp.max_idle_timeout
  end

  def test_settings_default_returns_data_instance
    settings = QUIC::Settings.default
    assert_kind_of QUIC::Settings, settings
    assert_kind_of Data, settings
    assert_equal :cubic, settings.cc_algo
    assert_equal 10_000_000_000, settings.handshake_timeout
    assert_equal false, settings.no_pmtud
    assert_equal [], settings.alpn
  end

  def test_transport_params_with_overrides_one_field
    tp = QUIC::TransportParams.default.with(initial_max_data: 2**30)
    assert_equal 2**30, tp.initial_max_data
    assert_equal 100, tp.initial_max_streams_bidi
  end

  def test_settings_with_alpn_overrides_value
    settings = QUIC::Settings.default.with(alpn: ["h3"])
    assert_equal ["h3"], settings.alpn
  end

  def test_settings_default_verifies_peer
    settings = QUIC::Settings.default
    assert_equal :peer, settings.verify_mode
    assert_nil settings.ca_file
    assert_nil settings.ca_path
  end

  # Code written before the verification fields existed builds Settings
  # without them; it still gets the verifying defaults.
  def test_settings_new_without_verify_fields_uses_defaults
    settings = QUIC::Settings.new(
      cc_algo: :cubic, initial_rtt: 333_000_000, max_window: 0, max_stream_window: 0,
      handshake_timeout: 10_000_000_000, no_pmtud: false, alpn: []
    )
    assert_equal :peer, settings.verify_mode
    assert_nil settings.ca_file
    assert_nil settings.ca_path
    assert_nil settings.qlog_dir
  end

  def test_settings_default_prefers_v2
    settings = QUIC::Settings.default
    assert_equal :v1, settings.version
    assert_equal [:v2, :v1], settings.preferred_versions
    assert_equal [:v2, :v1], settings.available_versions
  end

  # Settings built before the version fields existed get the defaults.
  def test_settings_new_without_version_fields_uses_defaults
    settings = QUIC::Settings.new(
      cc_algo: :cubic, initial_rtt: 333_000_000, max_window: 0, max_stream_window: 0,
      handshake_timeout: 10_000_000_000, no_pmtud: false, alpn: []
    )
    assert_equal :v1, settings.version
    assert_equal [:v2, :v1], settings.preferred_versions
    assert_equal [:v2, :v1], settings.available_versions
  end

  # Data#with goes through initialize, so a Settings made by it holds frozen
  # copies too, and changing the Arrays passed in changes nothing.
  def test_settings_version_lists_are_frozen_copies
    preferred = [:v1]
    available = [:v1, :v2]
    settings = QUIC::Settings.default.with(preferred_versions: preferred, available_versions: available)
    preferred << :v2
    available.clear

    assert_equal [:v1], settings.preferred_versions
    assert_equal [:v1, :v2], settings.available_versions
    assert_predicate settings.preferred_versions, :frozen?
    assert_predicate settings.available_versions, :frozen?
    refute_predicate preferred, :frozen?
  end

  # Anything but an Array is left as it is, for the C extension to reject.
  def test_settings_keeps_a_non_array_version_list
    assert_equal :v2, QUIC::Settings.default.with(preferred_versions: :v2).preferred_versions
    assert_nil QUIC::Settings.default.with(available_versions: nil).available_versions
  end

  def test_settings_default_writes_no_qlog
    assert_nil QUIC::Settings.default.qlog_dir
    assert_nil QUIC::Settings.default.check_qlog_dir
  end

  def test_settings_default_caps_a_qlog_file_at_64_mib
    assert_equal 64 * 1024 * 1024, QUIC::Settings.default.qlog_max_bytes
  end

  # Settings built before qlog_max_bytes existed get the default.
  def test_settings_new_without_qlog_max_bytes_uses_the_default
    settings = QUIC::Settings.new(
      cc_algo: :cubic, initial_rtt: 333_000_000, max_window: 0, max_stream_window: 0,
      handshake_timeout: 10_000_000_000, no_pmtud: false, alpn: []
    )
    assert_equal 64 * 1024 * 1024, settings.qlog_max_bytes
  end

  # nil leaves the choice to the gem, also for a Settings built before
  # key_exchanges existed.
  def test_settings_key_exchanges_default_to_nil
    assert_nil QUIC::Settings.default.key_exchanges
    settings = QUIC::Settings.new(
      cc_algo: :cubic, initial_rtt: 333_000_000, max_window: 0, max_stream_window: 0,
      handshake_timeout: 10_000_000_000, no_pmtud: false, alpn: []
    )
    assert_nil settings.key_exchanges
  end

  def test_settings_key_exchanges_are_a_frozen_copy
    key_exchanges = [:x25519]
    settings = QUIC::Settings.default.with(key_exchanges: key_exchanges)
    key_exchanges << :secp256r1

    assert_equal [:x25519], settings.key_exchanges
    assert_predicate settings.key_exchanges, :frozen?
    assert_equal :x25519, settings.with(key_exchanges: :x25519).key_exchanges
  end

  def test_certificate_verify_failed_is_a_crypto_error
    assert_operator QUIC::Error::CertificateVerifyFailed, :<, QUIC::Error::CryptoError
    error = QUIC::Error::CertificateVerifyFailed.new("certificate verify failed")
    assert_nil error.tls_alert
    assert_nil error.verify_result
    assert_nil QUIC::Error::CryptoError.new("ERR_CRYPTO").tls_alert
  end

  def test_stream_id_alias
    s = build_stream(id: 4)
    assert_equal 4, s.id
    assert_equal 4, s.stream_id
  end

  def test_stream_initiator_table
    assert_equal :client_bidi, build_stream(id: 0).initiator
    assert_equal :server_bidi, build_stream(id: 1).initiator
    assert_equal :client_uni, build_stream(id: 2).initiator
    assert_equal :server_uni, build_stream(id: 3).initiator
    # Same pattern repeats for higher IDs.
    assert_equal :client_bidi, build_stream(id: 4).initiator
  end

  def test_stream_eof_is_false_initially
    refute_predicate build_stream(id: 0), :eof?
  end

  def test_stream_read_nonblock_raises_wait_readable_when_empty
    err = assert_raises(QUIC::Error::WaitReadable) { build_stream(id: 0).read_nonblock(1024) }
    assert_kind_of IO::WaitReadable, err
  end

  # The bytes are copied into the Stream's own send buffer, outside the
  # Ruby heap, which its memsize counts.
  def test_stream_write_returns_bytesize_and_holds_the_bytes
    s = build_stream(id: 0)
    before = ObjectSpace.memsize_of(s)
    assert_equal 5, s.write("hello")
    assert_operator ObjectSpace.memsize_of(s), :>=, before + 5
  end

  def test_stream_write_with_fin_sets_state
    s = build_stream(id: 0)
    s.write("bye", fin: true)
    # Once FIN is queued, further writes raise StreamClosed.
    assert_raises(QUIC::Error::StreamClosed) { s.write("more") }
  end

  # Stream#read must hand back whatever is already buffered before it goes
  # anywhere near the I/O loop. A bare Stream has no @client, so a read that
  # pumps first blows up with NoMethodError instead of returning the bytes.
  def test_stream_read_returns_buffered_bytes_without_pumping
    stream = build_stream(id: 0)
    stream.instance_variable_get(:@recv_buffer) << "hello"

    assert_equal "hel", stream.read(3)
    assert_equal "lo", stream.read(2)
  end

  # A bare Stream (@client == nil) escapes the ngtcp2 call and only flips
  # the internal reset flag, mirroring #write's bare-Stream escape. After
  # #reset, the existing quic_stream_enqueue guard makes #write raise
  # QUIC::Error::StreamClosed.
  def test_stream_reset_marks_write_side_closed
    s = build_stream(id: 0)
    assert_nil s.reset
    assert_raises(QUIC::Error::StreamClosed) { s.write("data") }
  end

  def test_stream_reset_accepts_error_code
    s = build_stream(id: 0)
    assert_nil s.reset(42)
    assert_raises(QUIC::Error::StreamClosed) { s.write_nonblock("data") }
  end

  def test_stream_reset_is_idempotent
    s = build_stream(id: 0)
    s.reset
    # Second reset must not raise.
    assert_nil s.reset
  end
end
