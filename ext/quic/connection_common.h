#ifndef QUIC_CONNECTION_COMMON_H
#define QUIC_CONNECTION_COMMON_H 1

#include <stdio.h>
#include <sys/types.h>

#include "quic.h"
#include "quic/ext.h"
#include "tls_context.h"

/* Length of the source connection ID this endpoint picks for itself. */
#define QUIC_SCID_LEN 8

/* Buffer size for #write_pkt. NGTCP2_MAX_UDP_PAYLOAD_SIZE (1200) is the
   minimum destlen ngtcp2 accepts. Revisit when PMTUD is enabled (Phase 4+). */
#define QUIC_WRITE_PKT_BUFLEN NGTCP2_MAX_UDP_PAYLOAD_SIZE

/* Size of a connection's qlog buffer (quic_conn_t.qlog_buf). Holds four of
   ngtcp2's largest records (NGTCP2_QLOG_BUFLEN, 4096 bytes). */
#define QUIC_QLOG_BUFLEN (16 * 1024)

/* How many of the versions a Version Negotiation packet offers a client
   keeps for QUIC::Error::VersionNegotiation's message. */
#define QUIC_VN_OFFERED_MAX 8

/* Whether the stream handler h has member, judged by the size it was built
   with: a handler built against an older quic/ext.h is shorter, and its
   memory ends before the members added since. Compared with the end of the
   member, not the start of the next one, so trailing padding does not
   count. */
#define QUIC_EXT_HANDLER_HAS(h, member)                                        \
  ((h)->size >= offsetof(quic_ext_stream_handler, member) + sizeof((h)->member))

/* A QUIC::Endpoint (endpoint.c). */
typedef struct quic_endpoint quic_endpoint_t;

/* The C side of a QUIC::Connection::Client or QUIC::Connection::Server. Both
   classes wrap it with quic_conn_data_type, so stream.c can reach the
   ngtcp2_conn of either through quic_conn_ptr. Only the constructors
   (_open / _accept) are class specific. */
typedef struct {
  ngtcp2_conn *conn;
  /* Client only. Referenced by cptls.ptls, which only keeps the pointer, so
     this has to outlive the ptls_t. */
  ptls_context_t tls_ctx;
  /* Server only. The shared context cptls.ptls was made from, holding the
     certificate chain, the signer and the ALPN list. This connection holds
     a reference, released in quic_conn_free after the ptls_t. */
  quic_tls_ctx_t *tls;
  /* Client only. Referenced by tls_ctx.verify_certificate when verify_mode
     is :peer. Holds a reference to an X509_STORE, released in
     quic_conn_free. */
  ptls_openssl_verify_certificate_t verify_cert;
  bool verify_cert_initialized;
  /* Filled by quic_override_verify_cb during the handshake so that a failed
     read_pkt can raise CertificateVerifyFailed with the X509 error. */
  bool verify_failed;
  int verify_result; /* X509_V_ERR_*, 0 when the server sent no certificate */
  /* The TLS native handle handed to ngtcp2 (&cptls, not cptls.ptls). */
  ngtcp2_crypto_picotls_ctx cptls;
  /* [0]: QUIC transport params, filled in by ngtcp2; [1]: terminator. */
  ptls_raw_extension_t tls_exts[2];
  /* Client only. ALPN list handed to picotls, which keeps the pointers for
     the whole handshake (unlike SSL_set_alpn_protos, which copies). The
     entries point into alpn_buf, and both are owned by this struct. */
  ptls_iovec_t *alpn;
  size_t alpn_count;
  uint8_t *alpn_buf;
  ngtcp2_cid scid;
  ngtcp2_cid dcid;
  /* ngtcp2 1.x requires applications to associate an ngtcp2_conn with the
     TLS object so that crypto callbacks (e.g. add_handshake_data) can recover
     the conn. picotls carries it in the ptls_t's data pointer, set via
     ptls_get_data_ptr. The ref must outlive the ptls_t. */
  ngtcp2_crypto_conn_ref conn_ref;
  /* Back-reference to the Client or Server Ruby object that owns this
     struct. ngtcp2 callbacks receive a void* user_data equal to this
     struct, and reach @streams and @accept_queue via owner. We are stored
     INSIDE owner via TypedData_Wrap_Struct, so owner is guaranteed alive
     while we exist (no dmark needed). GC.compact may relocate owner, so
     quic_conn_compact updates this field via rb_gc_location.

     A stream's callbacks get its QUIC::Stream's quic_stream_t from
     ngtcp2's stream_user_data, which is only safe while @streams keeps
     that Stream alive. So a Stream goes into @streams before ngtcp2 is
     given its struct, and leaves only at the end of the stream_close
     callback, which must not fail after that: a failing stream_close
     leaves the stream in ngtcp2, pointing at a struct GC may free. */
  VALUE owner;
  /* An exception raised by Ruby code inside an ngtcp2 callback, caught with
     rb_protect so that it does not unwind through ngtcp2's frames. #read_pkt,
     #write_pkt and #handle_expiry re-raise it once ngtcp2 has returned.
     Qnil when there is none. Marked by quic_conn_data_type's dmark. */
  VALUE pending_exc;
  /* The C stream handler registered through the quic_ext_api table
     (set_stream_handler), or NULL. With a handler the connection makes no
     QUIC::Stream objects: every stream callback goes to the handler, and
     #write_pkt pulls stream data from it. handler_owner is marked while the
     connection lives. */
  const quic_ext_stream_handler *handler;
  void *handler_ud;
  VALUE handler_owner;
  /* The time #read_pkt, #write_pkt or #handle_expiry read on entry. Handed
     to the handler as `ts`, since ngtcp2 callbacks receive no time. */
  ngtcp2_tstamp now;
  /* The application error the handler left with set_application_error, to
     close the connection with after it reports a failure. */
  ngtcp2_ccerr close_error;
  bool close_error_set;
  /* Set by the constructor. Decides which peer-initiated streams
     recv_stream_data queues for #accept_stream. */
  bool is_server;
  /* The bytes the QUIC::Streams of this connection have queued and not yet
     handed to ngtcp2, stopped streams excepted. ngtcp2 takes off the
     connection's flow control window only what it has sent, so #write and
     #write_nonblock take this off as well. */
  uint64_t stream_unsent;
  /* The qlog file, <qlog_dir>/<SCID>.sqlog.
     - qlog_fd: the file while ngtcp2 writes qlog to it, else -1.
     - qlog_buf / qlog_buflen: the records not yet written out, in a buffer
       of QUIC_QLOG_BUFLEN bytes that exists only while qlog_fd is open.
       ngtcp2 hands over one whole record per qlog_write call, and the
       buffer is written out only when the next one does not fit, on
       #flush_qlog and on closing. A write-out may take several write(2)s,
       but once it is done (or truncated after a failure) the file ends
       with a whole record.
     - qlog_written: the file's length, all of it written by this struct.
     - qlog_committed: where the last record written out in full ends. A
       failed write truncates the file back to it and stops the qlog.
     - qlog_max_bytes: Settings#qlog_max_bytes, 0 for no limit. A record
       that would take qlog_written + qlog_buflen past it is dropped and
       stops the qlog, so the file never grows past it.
     quic_conn_close_qlog is the only thing that closes the file: wherever
     the connection ends, on NGTCP2_QLOG_WRITE_FLAG_FIN, sent by
     ngtcp2_conn_del, and at qlog_max_bytes. ngtcp2 keeps calling qlog_write
     after that, and those calls do nothing. */
  int qlog_fd;
  uint8_t *qlog_buf;
  size_t qlog_buflen;
  off_t qlog_written;
  off_t qlog_committed;
  uint64_t qlog_max_bytes;
  /* The absolute path of the qlog file (#qlog_path), a frozen String set
     when the file was opened, and kept after it is closed. Qnil when no
     file was opened. A reconnect after Version Negotiation replaces it with
     the new file's, or Qnil. */
  VALUE qlog_path;
  /* Client only, for Version Negotiation (connection_client.c), which
     makes a new ngtcp2_conn and ptls_t in this struct.
     - vn_candidates: the preferred_versions also in available_versions, in
       order of preference; what the client may switch to.
     - vn_offered / vn_offeredlen: the first QUIC_VN_OFFERED_MAX versions
       the Version Negotiation packet offered, and how many it offered.
     - vn_version: the one recv_version_negotiation chose, 0 for none.
     - rebuild_failed: making the new connection failed, so there is no
       ngtcp2_conn any more. */
  uint32_t vn_candidates[2];
  size_t vn_candidateslen;
  uint32_t vn_offered[QUIC_VN_OFFERED_MAX];
  size_t vn_offeredlen;
  uint32_t vn_version;
  bool rebuild_failed;
  /* The rest is for a connection a QUIC::Endpoint made, and stays zero (nil)
     otherwise. endpoint is the Endpoint whose table holds this connection,
     NULL once it has left the table; endpoint_owner is that Endpoint's
     object, marked so that it outlives the connections it holds. */
  bool from_endpoint;
  quic_endpoint_t *endpoint;
  VALUE endpoint_owner;
  /* Why the Endpoint closed the connection (Connection#error): nil for a
     close by the peer, by idle timeout or by #close. */
  VALUE error;
  /* When the closing or draining period ends; 0 while the connection is
     open. */
  ngtcp2_tstamp close_deadline;
  /* The CONNECTION_CLOSE packet built on entering the closing period, sent
     again for packets the peer keeps sending, at most three times what they
     add up to and with exponential backoff (examples/server.cc). */
  VALUE closebuf;
  uint64_t close_bytes_recv;
  uint64_t close_bytes_sent;
  uint64_t close_pkts_recv;
  uint64_t close_next_pkts_recv;
} quic_conn_t;

extern const rb_data_type_t quic_conn_data_type;

/* How many entries quic_key_exchanges has room for, besides the NULL. */
#define QUIC_CLASSIC_KEY_EXCHANGES 3

extern ptls_key_exchange_algorithm_t
    *quic_key_exchanges[QUIC_CLASSIC_KEY_EXCHANGES + 1];
extern ptls_cipher_suite_t *quic_cipher_suites[];

/* Allocator for both connection classes. The struct starts zeroed, except
   its VALUE fields, which start as Qnil, and qlog_fd, which starts as -1. */
VALUE quic_conn_alloc(VALUE klass);

/* CLOCK_MONOTONIC in ngtcp2's units (nanoseconds). */
ngtcp2_tstamp quic_now(void);

/* Run body(arg), Ruby code an ngtcp2 callback of c calls, under rb_protect.
   An exception is kept in c->pending_exc (the first one wins; ngtcp2 stops
   at the first failing callback anyway) and turned into
   NGTCP2_ERR_CALLBACK_FAILURE, so that it never unwinds through ngtcp2. */
int quic_conn_protect(quic_conn_t *c, VALUE (*body)(VALUE), void *arg);

/* Build the next packet of the connection self (wrapping c) into dest of
   QUIC_WRITE_PKT_BUFLEN bytes, as #write_pkt does, and store its path in
   *path. Returns the packet's length, 0 when there is nothing to send, or a
   negative ngtcp2 error. Never raises for the connection's own failures: an
   exception from a Ruby callback is left in c->pending_exc. */
ngtcp2_ssize quic_conn_write_pkt_raw(VALUE self, quic_conn_t *c,
                                     ngtcp2_path *path, uint8_t *dest);

/* Feed one datagram to the connection, as #read_pkt does, and return what
   ngtcp2_conn_read_pkt returned. Like quic_conn_write_pkt_raw, it leaves an
   exception from a Ruby callback in c->pending_exc. */
int quic_conn_read_pkt_raw(quic_conn_t *c, const ngtcp2_path *path,
                           const uint8_t *data, size_t datalen);

/* The exception #read_pkt raises for rv, an error ngtcp2_conn_read_pkt
   returned: a CryptoError (or CertificateVerifyFailed) with the TLS alert
   for NGTCP2_ERR_CRYPTO, quic_ngtcp2_error_new(rv) otherwise. */
VALUE quic_conn_error_new(quic_conn_t *c, int rv);

/* Build a QUIC::Connection::Server of class klass for the client whose
   first Initial is hd, received on path, with the TLS context tls_context
   (a QUIC::TLSContext). ep is the Endpoint that will hold it (its object
   ep_owner), or NULL for Server.accept. Raises if ngtcp2 or picotls cannot
   set the connection up. */
VALUE quic_server_conn_new(VALUE klass, const ngtcp2_pkt_hd *hd,
                           const ngtcp2_path *path, VALUE tls_context,
                           VALUE transport_params, VALUE settings_v,
                           quic_endpoint_t *ep, VALUE ep_owner);

/* The struct of a Client or Server, whether or not it has an ngtcp2_conn.
   The constructors call it before they make one; GC paths, ngtcp2 callbacks
   and an Endpoint's own connections use it too. */
quic_conn_t *quic_conn_get(VALUE self);

/* Like quic_conn_get, for a Ruby method that touches c->conn: raises
   QUIC::Error::InvalidState when there is no ngtcp2_conn (an object made
   with .allocate, or a client whose reconnect after Version Negotiation
   failed), instead of letting ngtcp2 dereference NULL. */
quic_conn_t *quic_conn_get_open(VALUE self);

/* The raw ngtcp2_conn of a Client or Server, for stream.c to issue ngtcp2
   calls (e.g. ngtcp2_conn_shutdown_stream_read) on streams whose @client is
   that connection. The caller must keep the connection object alive for the
   duration of the call. Raises like quic_conn_get_open. */
ngtcp2_conn *quic_conn_ptr(VALUE owner);

/* #read_pkt of client c got NGTCP2_ERR_RECV_VERSION_NEGOTIATION: connect
   again in the version recv_version_negotiation chose, or raise
   QUIC::Error::VersionNegotiation when it found none. A failed reconnect
   leaves c without an ngtcp2_conn and raises. */
void quic_client_handle_version_negotiation(quic_conn_t *c);

/* ngtcp2_crypto_conn_ref.get_conn for quic_conn_t. */
ngtcp2_conn *quic_conn_get_conn(ngtcp2_crypto_conn_ref *conn_ref);

void quic_require_binary(VALUE str, const char *name);

/* str must be a binary String holding an AF_INET or AF_INET6 sockaddr of
   exactly that family's size, as Addrinfo#to_sockaddr makes. ngtcp2 copies
   an address by its length into storage only as large as sockaddr_in6, so
   anything longer would overrun it. Raises ArgumentError otherwise. */
void quic_require_sockaddr(VALUE str, const char *name);

/* Validate a path argument and return it as a String, or Qnil for nil.
   Accepts a String or anything responding to #to_path, and raises
   ArgumentError for any other type or a path containing NUL. */
VALUE quic_path_value(VALUE value, const char *name);

/* Copy alpn_ary, an Array of 1-255 byte Strings, into a list and a buffer
   the list's entries point into. Both are stored in *list and *buf as soon
   as they are allocated, for the caller to release with xfree even when
   this raises. An empty Array allocates nothing and sets *count to 0. */
void quic_copy_alpn(VALUE alpn_ary, ptls_iovec_t **list, size_t *count,
                    uint8_t **buf);

/* Copy settings.alpn into memory owned by c (c->alpn / c->alpn_buf). An
   empty list leaves c->alpn_count at 0. */
void quic_conn_copy_alpn(quic_conn_t *c, VALUE settings_v);

/* Give the peer back the stream stream_id used up, if it is a
   bidirectional stream the peer opened, as ngtcp2's examples/server.cc
   does when such a stream closes. Without this the peer can open only
   initial_max_streams_bidi streams over the whole connection. */
void quic_conn_give_back_peer_stream(ngtcp2_conn *conn, int64_t stream_id);

/* QUIC::Settings#version, #preferred_versions and #available_versions as
   ngtcp2 takes them. ngtcp2_conn_*_new copies the arrays, so a struct on the
   caller's stack only has to outlive that call. Only v1 and v2 exist, so a
   list without duplicates holds at most two. */
typedef struct {
  uint32_t chosen;
  uint32_t preferred[2];
  size_t preferredlen;
  uint32_t available[2];
  size_t availablelen;
} quic_versions_buf;

/* Read and check the three version settings of settings_v into *vbuf.
   Raises ArgumentError unless version is :v1 or :v2 and both lists are
   non-empty Arrays of :v1 and :v2 without duplicates. */
void quic_read_versions(VALUE settings_v, quic_versions_buf *vbuf);

/* Whether a server with these settings takes a client that starts with
   version: one in preferred_versions or available_versions. */
bool quic_versions_accept(const quic_versions_buf *vbuf, uint32_t version);

void quic_fill_transport_params(ngtcp2_transport_params *params, VALUE tp);

/* Read settings_v.qlog_max_bytes: 0 for nil (no limit), else the limit.
   Raises ArgumentError unless it is nil or an Integer from 1 to
   INT64_MAX. */
uint64_t quic_read_qlog_max_bytes(VALUE settings_v);

/* Fill *settings from st, a QUIC::Settings. The version lists are read into
   *vbuf, which *settings points into, so vbuf has to live as long as
   settings is used. */
void quic_fill_settings(ngtcp2_settings *settings, VALUE st,
                        quic_versions_buf *vbuf);

/* When settings_v.qlog_dir is set, open <qlog_dir>/<c->scid in hex>.sqlog
   (as ngtcp2's examples name it), allocate its buffer and have ngtcp2 write
   the connection's qlog there. A relative qlog_dir is expanded against the
   current directory, and c->qlog_path is set to the file's absolute path.
   c->scid must be set, and c must have no qlog file open. A file that
   cannot be opened (a symbolic link included) only goes without qlog, and
   leaves c->qlog_path nil: QUIC::Settings#check_qlog_dir already caught a
   wrong directory when the connection or Endpoint was set up. */
void quic_conn_open_qlog(quic_conn_t *c, VALUE settings_v,
                         ngtcp2_settings *settings);

/* Write out c's buffered qlog records and close the file, if open. A failed
   write truncates the file back to the last whole record. Called wherever the
   connection ends, so that the file does not wait for GC, and where the qlog
   reaches Settings#qlog_max_bytes; what ngtcp2 logs afterwards goes nowhere.
   Calls no Ruby code, since quic_conn_free calls it too. */
void quic_conn_close_qlog(quic_conn_t *c);

/* Zero *callbacks and fill in everything both endpoints share. The caller
   adds the endpoint specific ones (client_initial / recv_retry, or
   recv_client_initial). */
void quic_conn_fill_common_callbacks(ngtcp2_callbacks *callbacks);

/* Define the packet I/O, timer, state and stream methods on klass. */
void quic_conn_define_shared_methods(VALUE klass);

/* The quic_ext_api table (ext_api.c) that quic_ext_get_api hands out. */
extern const quic_ext_api quic_ext_api_table;

#endif /* QUIC_CONNECTION_COMMON_H */
