# frozen_string_literal: true

module QUIC
  Settings = Data.define(
    :cc_algo,
    :initial_rtt,
    :max_window,
    :max_stream_window,
    :handshake_timeout,
    :no_pmtud,
    :alpn,
    :verify_mode,
    :ca_file,
    :ca_path,
    :qlog_dir,
    :version,
    :preferred_versions,
    :available_versions,
    :qlog_max_bytes,
    :key_exchanges
  )

  class Settings
    DEFAULT_VERSIONS = [:v2, :v1].freeze
    DEFAULT_QLOG_MAX_BYTES = 64 * 1024 * 1024
    private_constant :DEFAULT_VERSIONS, :DEFAULT_QLOG_MAX_BYTES

    # verify_mode (:peer or :none), ca_file and ca_path control server
    # certificate verification. They default here so that callers building a
    # Settings without them keep working.
    #
    # With verify_mode :peer and both ca_file and ca_path nil, the system
    # default store is used, and SSL_CERT_FILE / SSL_CERT_DIR are honoured.
    # That store is loaded once per process, the first time a connection needs
    # it; later changes to those variables or to the CA bundle are not picked
    # up. Setting ca_file or ca_path trusts only the certificates found there.
    # With verify_mode :none, ca_file and ca_path are ignored.
    #
    # Only a client uses verify_mode, ca_file and ca_path. A server ignores
    # them, since it does not ask for a client certificate.
    #
    # qlog_dir (a String or Pathname) makes every connection write its qlog
    # to <qlog_dir>/<its first source connection ID in hex>.sqlog. A file
    # that cannot be opened when a connection is made only costs that
    # connection's qlog. Records are buffered, and written out whole when
    # the buffer (16 KiB) fills up, on Connection#flush_qlog and when the
    # connection ends or its qlog stops.
    #
    # qlog_max_bytes caps each qlog file: an Integer from 1 to 2**63 - 1
    # (64 MiB unless given), or nil for no limit. The record that would
    # take a file past it is dropped with every one after it, and the file,
    # which ends with the last whole record, is closed; the connection goes
    # on without qlog. A client that connects again after Version
    # Negotiation counts its new file from 0. Client.new,
    # Connection::Server.accept and Endpoint.new raise ArgumentError for
    # anything else, with or without qlog_dir.
    #
    # version, preferred_versions and available_versions choose the QUIC
    # versions (:v1 for RFC 9000, :v2 for RFC 9369):
    #
    # - version is the one a client starts with. A server does not read it.
    # - preferred_versions lists the versions in order of preference. A server
    #   upgrades a client to the first of them the client can use (compatible
    #   version negotiation) and lists them in its Version Negotiation
    #   packets.
    # - available_versions is what goes into the version_information
    #   transport parameter.
    #
    # A server accepts a client that starts with any version in either list.
    # With the defaults on both ends, a client starts with v1 and the server
    # moves the connection to v2; a peer that knows only v1 stays on v1.
    #
    # Both lists are copied and frozen here, so changing the Array that was
    # passed in later changes no Settings.
    #
    # key_exchanges lists the key exchanges a client offers, in order of
    # preference: :x25519mlkem768, :x25519, :secp256r1 and :secp384r1. nil
    # offers them all in that order, :x25519mlkem768 only where OpenSSL can
    # run it. Client.new raises ArgumentError for anything else, and for a
    # list with an :x25519mlkem768 OpenSSL cannot run. A server does not read
    # it. The list is copied and frozen too.
    def initialize(verify_mode: :peer, ca_file: nil, ca_path: nil, qlog_dir: nil,
      version: :v1, preferred_versions: DEFAULT_VERSIONS, available_versions: DEFAULT_VERSIONS,
      qlog_max_bytes: DEFAULT_QLOG_MAX_BYTES, key_exchanges: nil, **rest)
      # Anything but an Array is left for the C extension to reject.
      preferred_versions = preferred_versions.dup.freeze if preferred_versions.is_a?(Array)
      available_versions = available_versions.dup.freeze if available_versions.is_a?(Array)
      key_exchanges = key_exchanges.dup.freeze if key_exchanges.is_a?(Array)
      super
    end

    def self.default
      new(
        cc_algo: :cubic,
        initial_rtt: 333_000_000,
        max_window: 0,
        max_stream_window: 0,
        handshake_timeout: 10_000_000_000,
        no_pmtud: false,
        alpn: [],
        verify_mode: :peer,
        ca_file: nil,
        ca_path: nil,
        qlog_dir: nil,
        version: :v1,
        preferred_versions: DEFAULT_VERSIONS,
        available_versions: DEFAULT_VERSIONS,
        qlog_max_bytes: DEFAULT_QLOG_MAX_BYTES,
        key_exchanges: nil
      )
    end

    # Raises ArgumentError unless qlog_dir is nil or a directory this
    # process can write to. Client.new, Connection::Server.accept and
    # Endpoint.new call it, so that a wrong qlog_dir shows up when they are
    # set up rather than as qlog files that never appear.
    def check_qlog_dir
      return if qlog_dir.nil?

      path = qlog_dir.respond_to?(:to_path) ? qlog_dir.to_path : qlog_dir
      return if path.is_a?(String) && File.directory?(path) && File.writable?(path)

      raise ArgumentError, "qlog_dir is not a writable directory: #{path}"
    end
  end
end
