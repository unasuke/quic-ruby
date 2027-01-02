#include "connection_common.h"

#include <string.h>

#include <openssl/err.h>
#include <openssl/rand.h>

/* The system default store is loaded once per process: reading the CA bundle
   takes several milliseconds. X509_STORE is reference counted and safe to
   share across verifications; creation runs under the GVL. Never freed. */
static X509_STORE *quic_default_store;

static X509_STORE *quic_get_default_store(void) {
  if (quic_default_store == NULL) {
    X509_STORE *store = X509_STORE_new();
    if (store == NULL || X509_STORE_set_default_paths(store) != 1) {
      X509_STORE_free(store);
      rb_raise(rb_eRuntimeError,
               "failed to load the default certificate store");
    }
    quic_default_store = store;
  }
  return quic_default_store;
}

/* Record the X509 verification result so read_pkt can raise a descriptive
   error. The verdict itself is left to picotls: ret is returned unchanged.
   Runs synchronously inside read_pkt with the GVL held; it only writes to the
   struct and never touches Ruby objects. */
static int
quic_override_verify_cb(ptls_openssl_override_verify_certificate_t *self,
                        ptls_t *tls, int ret, int ossl_ret, X509 *cert,
                        STACK_OF(X509) * chain) {
  (void)self;
  (void)cert;
  (void)chain;
  ngtcp2_crypto_conn_ref *ref = *ptls_get_data_ptr(tls);
  quic_conn_t *c = (quic_conn_t *)ref->user_data;
  if (ret != 0) {
    c->verify_failed = true;
    c->verify_result = ossl_ret;
  }
  return ret;
}

static ptls_openssl_override_verify_certificate_t quic_override_verify = {
    quic_override_verify_cb,
};

/* Install picotls's certificate verifier on c->tls_ctx according to the
   verify_mode / ca_file / ca_path settings. Leaves verify_certificate NULL
   for verify_mode :none, which skips verification altogether. */
static void quic_client_setup_verify(quic_conn_t *c, VALUE settings_v,
                                     VALUE server_name) {
  VALUE mode = rb_funcall(settings_v, rb_intern("verify_mode"), 0);
  /* ca_file and ca_path are not even type-checked under :none. */
  if (mode == ID2SYM(rb_intern("none")))
    return;
  if (mode != ID2SYM(rb_intern("peer"))) {
    rb_raise(rb_eArgError,
             "verify_mode must be :peer or :none (got %+" PRIsVALUE ")", mode);
  }

  VALUE ca_file = quic_path_value(
      rb_funcall(settings_v, rb_intern("ca_file"), 0), "ca_file");
  VALUE ca_path = quic_path_value(
      rb_funcall(settings_v, rb_intern("ca_path"), 0), "ca_path");

  /* An empty name makes OpenSSL clear its host list and skip the name check,
     and both SNI and the check would silently stop at an embedded NUL. */
  if (RSTRING_LEN(server_name) == 0 ||
      memchr(RSTRING_PTR(server_name), '\0',
             (size_t)RSTRING_LEN(server_name)) != NULL) {
    rb_raise(rb_eArgError, "server_name must be a non-empty string without NUL "
                           "bytes when verify_mode is :peer");
  }
  /* X509_LOOKUP_hash_dir does not check that the directory exists. */
  if (!NIL_P(ca_path) &&
      !RTEST(rb_funcall(rb_cFile, rb_intern("directory?"), 1, ca_path))) {
    rb_raise(rb_eArgError, "ca_path is not a directory: %" PRIsVALUE, ca_path);
  }

  X509_STORE *store;
  bool own_store = !NIL_P(ca_file) || !NIL_P(ca_path);
  if (own_store) {
    /* Trust only what was given; the system store is not consulted. */
    store = X509_STORE_new();
    if (store == NULL) {
      rb_raise(rb_eRuntimeError, "X509_STORE_new failed");
    }
    if (X509_STORE_load_locations(
            store, NIL_P(ca_file) ? NULL : RSTRING_PTR(ca_file),
            NIL_P(ca_path) ? NULL : RSTRING_PTR(ca_path)) != 1) {
      X509_STORE_free(store);
      /* libcrypto is shared with Ruby's openssl extension; do not leave our
         failure on its error queue. */
      ERR_clear_error();
      if (NIL_P(ca_file)) {
        rb_raise(rb_eArgError, "failed to load ca_path: %" PRIsVALUE, ca_path);
      }
      rb_raise(rb_eArgError, "failed to load ca_file: %" PRIsVALUE, ca_file);
    }
  } else {
    store = quic_get_default_store();
  }

  /* init takes its own reference on the store, so ours can go right away. */
  int rv = ptls_openssl_init_verify_certificate(&c->verify_cert, store);
  if (own_store)
    X509_STORE_free(store);
  if (rv != 0) {
    rb_raise(rb_eRuntimeError, "ptls_openssl_init_verify_certificate failed");
  }
  c->verify_cert_initialized = true;
  c->verify_cert.override_callback = &quic_override_verify;
  c->tls_ctx.verify_certificate = &c->verify_cert.super;
}

/* Raise ArgumentError unless chosen, the version a client starts with, is
   in versions, its list called name. */
static void quic_client_require_chosen(uint32_t chosen,
                                       const uint32_t *versions, size_t len,
                                       const char *name) {
  for (size_t i = 0; i < len; i++) {
    if (versions[i] == chosen)
      return;
  }
  rb_raise(rb_eArgError, "version :%s must be in %s",
           chosen == NGTCP2_PROTO_VER_V2 ? "v2" : "v1", name);
}

/* What a client's ngtcp2_conn is made from: the arguments of _open, read and
   checked before anything is built or freed, so that a bad value changes
   nothing. The VALUEs live on the stack, which keeps them alive. */
struct quic_client_params {
  VALUE local_sockaddr;
  VALUE remote_sockaddr;
  VALUE server_name;
  VALUE settings_v;
  ngtcp2_settings settings;
  quic_versions_buf vbuf; /* settings points into it */
  ngtcp2_transport_params params;
};

static void quic_client_read_params(VALUE args, struct quic_client_params *p) {
  p->local_sockaddr = rb_hash_aref(args, ID2SYM(rb_intern("local_sockaddr")));
  p->remote_sockaddr = rb_hash_aref(args, ID2SYM(rb_intern("remote_sockaddr")));
  p->server_name = rb_hash_aref(args, ID2SYM(rb_intern("server_name")));
  p->settings_v = rb_hash_aref(args, ID2SYM(rb_intern("settings")));
  VALUE transport_params =
      rb_hash_aref(args, ID2SYM(rb_intern("transport_params")));

  quic_fill_settings(&p->settings, p->settings_v, &p->vbuf);
  /* ngtcp2 asserts both, so a wrong Settings would abort the process. */
  quic_client_require_chosen(p->vbuf.chosen, p->vbuf.preferred,
                             p->vbuf.preferredlen, "preferred_versions");
  quic_client_require_chosen(p->vbuf.chosen, p->vbuf.available,
                             p->vbuf.availablelen, "available_versions");
  quic_fill_transport_params(&p->params, transport_params);
}

/* ngtcp2_recv_version_negotiation. Keeps what the server offered for the
   error message and picks the version to switch to; #read_pkt does the rest
   once ngtcp2 has returned, in quic_client_handle_version_negotiation.
   ngtcp2 calls it at most once per ngtcp2_conn, and never for a packet
   that offers the version this one started with. */
static int quic_client_recv_version_negotiation_cb(ngtcp2_conn *conn,
                                                   const ngtcp2_pkt_hd *hd,
                                                   const uint32_t *sv,
                                                   size_t nsv,
                                                   void *user_data) {
  (void)conn;
  (void)hd;
  quic_conn_t *c = (quic_conn_t *)user_data;
  size_t kept = nsv < QUIC_VN_OFFERED_MAX ? nsv : QUIC_VN_OFFERED_MAX;
  memcpy(c->vn_offered, sv, kept * sizeof(sv[0]));
  c->vn_offeredlen = nsv;
  /* Every candidate is v1 or v2, which ngtcp2_select_version asserts. */
  c->vn_version =
      ngtcp2_select_version(c->vn_candidates, c->vn_candidateslen, sv, nsv);
  return 0;
}

struct quic_client_connect_args {
  quic_conn_t *c;
  struct quic_client_params *p;
  uint32_t chosen;
  uint32_t original;
};

/* Make c's ngtcp2_conn and ptls_t, starting with chosen. original is the
   version the client first started with: chosen itself, or the one Version
   Negotiation turned down. Raises; quic_client_connect cleans up. */
static VALUE quic_client_connect_body(VALUE arg) {
  struct quic_client_connect_args *a = (struct quic_client_connect_args *)arg;
  quic_conn_t *c = a->c;
  struct quic_client_params *p = a->p;

  /* Every time, not once: ngtcp2_crypto_picotls_deconfigure_session frees
     what the last session allocated without clearing the pointers, and
     ctx_init clears them along with the last handshake's properties. It
     clears additional_extensions too, which picotls asserts on. */
  ngtcp2_crypto_picotls_ctx_init(&c->cptls);
  /* [0] is filled in by configure_client_session with the QUIC transport
     parameters; [1] terminates the list. */
  c->tls_exts[0].type = UINT16_MAX;
  c->tls_exts[1].type = UINT16_MAX;
  c->cptls.handshake_properties.additional_extensions = c->tls_exts;

  /* New ones on a reconnect too, as examples/client.cc makes a new
     connection. */
  c->scid.datalen = QUIC_SCID_LEN;
  if (RAND_bytes(c->scid.data, QUIC_SCID_LEN) != 1) {
    rb_raise(rb_eRuntimeError, "RAND_bytes(scid) failed");
  }
  c->dcid.datalen = 8;
  if (RAND_bytes(c->dcid.data, 8) != 1) {
    rb_raise(rb_eRuntimeError, "RAND_bytes(dcid) failed");
  }

  ngtcp2_callbacks callbacks;
  quic_conn_fill_common_callbacks(&callbacks);
  callbacks.client_initial = ngtcp2_crypto_client_initial_cb;
  callbacks.recv_retry = ngtcp2_crypto_recv_retry_cb;
  callbacks.recv_version_negotiation = quic_client_recv_version_negotiation_cb;

  /* quic_fill_settings leaves it 0, which ngtcp2 takes as chosen. After a
     reconnect that would make it handle a second Version Negotiation and
     skip the downgrade check, so it is always set. */
  p->settings.original_version = a->original;

  /* Opened once the caller's values have all been read, so that a bad one
     leaves no file behind. quic_client_connect closes it on failure. */
  quic_conn_open_qlog(c, p->settings_v, &p->settings);

  /* Built only now: opening the qlog runs Ruby code, and GC.compact may
     move the bytes of an embedded String. */
  ngtcp2_path path = {
      {(struct sockaddr *)RSTRING_PTR(p->local_sockaddr),
       (ngtcp2_socklen)RSTRING_LEN(p->local_sockaddr)},
      {(struct sockaddr *)RSTRING_PTR(p->remote_sockaddr),
       (ngtcp2_socklen)RSTRING_LEN(p->remote_sockaddr)},
      NULL,
  };

  int rv =
      ngtcp2_conn_client_new(&c->conn, &c->dcid, &c->scid, &path, a->chosen,
                             &callbacks, &p->settings, &p->params, NULL, c);
  if (rv != 0)
    quic_raise_ngtcp2_error(rv);

  /* The TLS session is built last: configure_client_session derives the QUIC
     transport parameters from the conn, so it needs the conn to exist. */
  c->cptls.ptls = ptls_client_new(&c->tls_ctx);
  if (c->cptls.ptls == NULL)
    rb_raise(rb_eRuntimeError, "ptls_client_new failed");
  /* Let ngtcp2's crypto callbacks (add_handshake_data,
     set_encryption_secrets, ...) resolve the ngtcp2_conn from the ptls_t. */
  *ptls_get_data_ptr(c->cptls.ptls) = &c->conn_ref;
  if (ngtcp2_crypto_picotls_configure_client_session(&c->cptls, c->conn) != 0) {
    rb_raise(rb_eRuntimeError,
             "ngtcp2_crypto_picotls_configure_client_session failed");
  }
  c->cptls.handshake_properties.client.negotiated_protocols.list = c->alpn;
  c->cptls.handshake_properties.client.negotiated_protocols.count =
      c->alpn_count;
  /* ptls_set_server_name copies the name. */
  if (ptls_set_server_name(c->cptls.ptls, RSTRING_PTR(p->server_name),
                           (size_t)RSTRING_LEN(p->server_name)) != 0) {
    rb_raise(rb_eRuntimeError, "ptls_set_server_name failed");
  }

  ngtcp2_conn_set_tls_native_handle(c->conn, &c->cptls);
  return Qnil;
}

/* Free c's ngtcp2_conn and ptls_t in quic_conn_free's order and clear the
   pointers, so that nothing frees them again. ngtcp2_conn_del closes the
   qlog file (NGTCP2_QLOG_WRITE_FLAG_FIN); quic_conn_close_qlog covers one
   opened before ngtcp2_conn_client_new failed. Calls no Ruby code. */
static void quic_client_discard(quic_conn_t *c) {
  if (c->conn != NULL) {
    ngtcp2_conn_del(c->conn);
    c->conn = NULL;
  }
  if (c->cptls.ptls != NULL) {
    ngtcp2_crypto_picotls_deconfigure_session(&c->cptls);
    ptls_free(c->cptls.ptls);
    c->cptls.ptls = NULL;
  }
  quic_conn_close_qlog(c);
}

/* quic_client_connect_body, leaving c with neither an ngtcp2_conn nor a
   ptls_t when it raises. */
static void quic_client_connect(quic_conn_t *c, struct quic_client_params *p,
                                uint32_t chosen, uint32_t original) {
  struct quic_client_connect_args args = {c, p, chosen, original};
  int state = 0;
  rb_protect(quic_client_connect_body, (VALUE)&args, &state);
  if (state != 0) {
    quic_client_discard(c);
    rb_jump_tag(state);
  }
}

/* "no QUIC version in common with the server (offered: 0x00000001, ...)",
   the versions in the order the packet listed them. */
static VALUE quic_client_no_common_version_error(const quic_conn_t *c) {
  VALUE msg =
      rb_str_new_cstr("no QUIC version in common with the server (offered: ");
  size_t kept = c->vn_offeredlen < QUIC_VN_OFFERED_MAX ? c->vn_offeredlen
                                                       : QUIC_VN_OFFERED_MAX;
  if (kept == 0)
    rb_str_cat_cstr(msg, "none");
  for (size_t i = 0; i < kept; i++) {
    rb_str_catf(msg, "%s0x%08x", i == 0 ? "" : ", ",
                (unsigned int)c->vn_offered[i]);
  }
  if (c->vn_offeredlen > kept)
    rb_str_cat_cstr(msg, ", ...");
  rb_str_cat_cstr(msg, ")");

  VALUE exc = rb_exc_new_str(rb_eQUICErrorVersionNegotiation, msg);
  rb_ivar_set(exc, rb_intern("@code"),
              INT2NUM(NGTCP2_ERR_RECV_VERSION_NEGOTIATION));
  return exc;
}

void quic_client_handle_version_negotiation(quic_conn_t *c) {
  if (c->vn_version == 0) {
    /* The connection ends here. */
    quic_conn_close_qlog(c);
    rb_exc_raise(quic_client_no_common_version_error(c));
  }

  /* ngtcp2 drops Version Negotiation once it has processed an Initial, and
     no stream exists before the handshake (there is no 0-RTT), so nothing
     is lost by starting over. Checked all the same. */
  VALUE streams = rb_ivar_get(c->owner, rb_intern("@streams"));
  if (RB_TYPE_P(streams, T_HASH) && RHASH_SIZE(streams) != 0) {
    rb_raise(rb_eQUICErrorInvalidState,
             "Version Negotiation arrived after a stream was opened");
  }

  struct quic_client_params p;
  quic_client_read_params(rb_ivar_get(c->owner, rb_intern("@open_args")), &p);

  /* From here on c has no ngtcp2_conn until the new one is made; if that
     fails, quic_conn_get_open says why. */
  c->rebuild_failed = true;
  quic_client_discard(c);
  quic_client_connect(c, &p, c->vn_version, p.vbuf.chosen);
  c->rebuild_failed = false;
}

static VALUE quic_client_open(int argc, VALUE *argv, VALUE klass) {
  VALUE opts = Qnil;
  rb_scan_args(argc, argv, "0:", &opts);
  if (NIL_P(opts)) {
    rb_raise(rb_eArgError, "missing keywords: local_sockaddr, remote_sockaddr, "
                           "server_name, transport_params, settings");
  }

  VALUE local_sockaddr =
      rb_hash_aref(opts, ID2SYM(rb_intern("local_sockaddr")));
  VALUE remote_sockaddr =
      rb_hash_aref(opts, ID2SYM(rb_intern("remote_sockaddr")));
  VALUE server_name = rb_hash_aref(opts, ID2SYM(rb_intern("server_name")));
  VALUE transport_params =
      rb_hash_aref(opts, ID2SYM(rb_intern("transport_params")));
  VALUE settings_v = rb_hash_aref(opts, ID2SYM(rb_intern("settings")));

  if (NIL_P(local_sockaddr) || NIL_P(remote_sockaddr) || NIL_P(server_name) ||
      NIL_P(transport_params) || NIL_P(settings_v)) {
    rb_raise(rb_eArgError,
             "all keywords required: local_sockaddr, remote_sockaddr, "
             "server_name, transport_params, settings");
  }

  quic_require_sockaddr(local_sockaddr, "local_sockaddr");
  quic_require_sockaddr(remote_sockaddr, "remote_sockaddr");
  Check_Type(server_name, T_STRING);

  VALUE self = quic_conn_alloc(klass);
  rb_ivar_set(self, rb_intern("@server_name"), server_name);

  /* What the connection is made from, kept to make it again after Version
     Negotiation. The Strings are frozen copies, so that the caller changing
     its own cannot change what the second connection is made from. */
  VALUE open_args = rb_hash_new();
  rb_hash_aset(open_args, ID2SYM(rb_intern("local_sockaddr")),
               rb_str_new_frozen(local_sockaddr));
  rb_hash_aset(open_args, ID2SYM(rb_intern("remote_sockaddr")),
               rb_str_new_frozen(remote_sockaddr));
  rb_hash_aset(open_args, ID2SYM(rb_intern("server_name")),
               rb_str_new_frozen(server_name));
  rb_hash_aset(open_args, ID2SYM(rb_intern("transport_params")),
               transport_params);
  rb_hash_aset(open_args, ID2SYM(rb_intern("settings")), settings_v);
  rb_obj_freeze(open_args);
  rb_ivar_set(self, rb_intern("@open_args"), open_args);

  quic_conn_t *c = quic_conn_get(self);
  c->owner = self;
  c->is_server = false;

  /* What follows is set up once and kept across a reconnect. */

  /* An empty list means no ALPN extension, matching the old
     skip-SSL_set_alpn_protos path. */
  quic_conn_copy_alpn(c, settings_v);

  VALUE key_exchanges = rb_funcall(settings_v, rb_intern("key_exchanges"), 0);
  if (NIL_P(key_exchanges))
    quic_key_exchanges_classic(c->key_exchanges);
  else
    quic_key_exchanges_read(key_exchanges, c->key_exchanges);
  c->tls_ctx = (ptls_context_t){
      .random_bytes = ptls_openssl_random_bytes,
      .get_time = &ptls_get_time,
      .key_exchanges = c->key_exchanges,
      .cipher_suites = quic_cipher_suites,
      /* No session resumption yet, so this has no effect today. Keep it so that
         when resumption is added, PSK-only (non-forward-secret) resumption is
         refused rather than silently accepted. */
      .require_dhe_on_psk = 1,
  };
  if (ngtcp2_crypto_picotls_configure_client_context(&c->tls_ctx) != 0) {
    rb_raise(rb_eRuntimeError,
             "ngtcp2_crypto_picotls_configure_client_context failed");
  }

  /* ptls_client_new keeps a pointer to tls_ctx, so the verifier has to be in
     place before it runs. */
  quic_client_setup_verify(c, settings_v, server_name);

  /* get_conn reads c->conn, so the ref follows a reconnect. */
  c->conn_ref.get_conn = quic_conn_get_conn;
  c->conn_ref.user_data = c;

  struct quic_client_params p;
  quic_client_read_params(open_args, &p);

  /* What Version Negotiation can switch to: a version the client both
     prefers and announces. */
  c->vn_candidateslen = 0;
  for (size_t i = 0; i < p.vbuf.preferredlen; i++) {
    for (size_t j = 0; j < p.vbuf.availablelen; j++) {
      if (p.vbuf.preferred[i] == p.vbuf.available[j]) {
        c->vn_candidates[c->vn_candidateslen++] = p.vbuf.preferred[i];
        break;
      }
    }
  }

  quic_client_connect(c, &p, p.vbuf.chosen, p.vbuf.chosen);

  /* Stream registry: stream_id (Integer) -> QUIC::Stream.
     Populated by #open_bidi_stream / #open_uni_stream and the stream_open
     callback. Entries are removed in the stream_close callback. */
  rb_ivar_set(self, rb_intern("@streams"), rb_hash_new());

  /* FIFO of peer-initiated streams awaiting #accept_stream. The
     recv_stream_data callback pushes each new peer stream here once. */
  rb_ivar_set(self, rb_intern("@accept_queue"), rb_ary_new());

  return self;
}

void Init_quic_connection_client(VALUE rb_mQUICConnectionArg) {
  rb_cQUICConnectionClient =
      rb_define_class_under(rb_mQUICConnectionArg, "Client", rb_cObject);
  rb_define_alloc_func(rb_cQUICConnectionClient, quic_conn_alloc);
  rb_define_singleton_method(rb_cQUICConnectionClient, "_open",
                             quic_client_open, -1);
  quic_conn_define_shared_methods(rb_cQUICConnectionClient);
}
