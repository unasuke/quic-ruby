#include "key_exchange.h"

#include <openssl/err.h>

/* Every key exchange with its name in Settings#key_exchanges, in the default
   order of preference. X25519MLKEM768 has no algo if this extension was built
   without it. */
static const struct quic_key_exchange {
  const char *name;
  ptls_key_exchange_algorithm_t *algo;
} quic_key_exchanges[] = {
#if PTLS_OPENSSL_HAVE_X25519MLKEM768
    {"x25519mlkem768", &ptls_openssl_x25519mlkem768},
#else
    {"x25519mlkem768", NULL},
#endif
    {"x25519", &ptls_openssl_x25519},
    {"secp256r1", &ptls_openssl_secp256r1},
#if PTLS_OPENSSL_HAVE_SECP384R1
    {"secp384r1", &ptls_openssl_secp384r1},
#endif
};

#define QUIC_X25519MLKEM768 (&quic_key_exchanges[0])
#define QUIC_KEY_EXCHANGES                                                     \
  (sizeof(quic_key_exchanges) / sizeof(quic_key_exchanges[0]))

_Static_assert(QUIC_KEY_EXCHANGES <= QUIC_MAX_KEY_EXCHANGES,
               "quic_key_exchange_list has room for every key exchange");

#if PTLS_OPENSSL_HAVE_X25519MLKEM768
/* Whether libcrypto can run algo, found out by making a key and then doing
   the server's half of a key exchange with it. The headers alone do not tell:
   libcrypto.so.3 may be older at run time than at build time, and a FIPS
   provider or openssl.cnf may leave algo out. Calls nothing of Ruby's, and
   leaves libcrypto's error queue, which is shared with Ruby's openssl
   extension, as it was. */
static bool quic_tls_kex_usable(ptls_key_exchange_algorithm_t *algo) {
  ptls_key_exchange_context_t *key = NULL;
  bool usable = false;

  ERR_set_mark();
  if (algo->create(algo, &key) == 0) {
    ptls_iovec_t ciphertext = {NULL, 0};
    ptls_iovec_t secret = {NULL, 0};
    usable = algo->exchange(algo, &ciphertext, &secret, key->pubkey) == 0;
    /* Without a place to put a secret this only releases key. */
    key->on_exchange(&key, 1, NULL, ptls_iovec_init(NULL, 0));
    /* picotls malloc()ed these. Both are NULL if the exchange failed. */
    free(ciphertext.base);
    if (secret.base != NULL) {
      ptls_clear_memory(secret.base, secret.len);
      free(secret.base);
    }
  }
  ERR_pop_to_mark();
  return usable;
}
#endif

/* Put every key exchange from quic_key_exchanges[from] on, and the NULL,
   into out. */
static void quic_key_exchanges_fill(quic_key_exchange_list out, size_t from) {
  size_t n = 0;
  for (size_t i = from; i < QUIC_KEY_EXCHANGES; i++)
    out[n++] = quic_key_exchanges[i].algo;
  out[n] = NULL;
}

void quic_key_exchanges_usable(quic_key_exchange_list out) {
  size_t from = 1;
#if PTLS_OPENSSL_HAVE_X25519MLKEM768
  if (quic_tls_kex_usable(QUIC_X25519MLKEM768->algo))
    from = 0;
#endif
  quic_key_exchanges_fill(out, from);
}

void quic_key_exchanges_classic(quic_key_exchange_list out) {
  quic_key_exchanges_fill(out, 1);
}

/* NULL for anything but the Symbol of a known name. */
static const struct quic_key_exchange *quic_key_exchange_find(VALUE sym) {
  for (size_t i = 0; i < QUIC_KEY_EXCHANGES; i++) {
    if (sym == ID2SYM(rb_intern(quic_key_exchanges[i].name)))
      return &quic_key_exchanges[i];
  }
  return NULL;
}

/* Raise ArgumentError if X25519MLKEM768, asked for by name, cannot be used. */
#if !PTLS_OPENSSL_HAVE_X25519MLKEM768
NORETURN(static void quic_require_x25519mlkem768(void));
#endif
static void quic_require_x25519mlkem768(void) {
#if PTLS_OPENSSL_HAVE_X25519MLKEM768
  if (!quic_tls_kex_usable(QUIC_X25519MLKEM768->algo))
    rb_raise(rb_eArgError,
             "key_exchanges lists :x25519mlkem768, which this libcrypto cannot "
             "run (%s)",
             OpenSSL_version(OPENSSL_VERSION));
#else
  /* The libcrypto in use may be newer, so its version would mislead. */
  rb_raise(rb_eArgError,
           "key_exchanges lists :x25519mlkem768, which needs the gem built "
           "with OpenSSL 3.5 or later (built with %s)",
           OPENSSL_VERSION_TEXT);
#endif
}

void quic_key_exchanges_read(VALUE ary, quic_key_exchange_list out) {
  long len = RB_TYPE_P(ary, T_ARRAY) ? RARRAY_LEN(ary) : 0;
  bool valid = len > 0;
  for (long i = 0; valid && i < len; i++)
    valid = quic_key_exchange_find(RARRAY_AREF(ary, i)) != NULL;
  if (!valid) {
    rb_raise(rb_eArgError,
             "key_exchanges must be nil or a non-empty Array of "
             ":x25519mlkem768, :x25519, :secp256r1 and :secp384r1 "
             "(got %+" PRIsVALUE ")",
             ary);
  }

  /* Without duplicates, no more than QUIC_KEY_EXCHANGES get through. */
  for (long i = 0; i < len; i++) {
    VALUE sym = RARRAY_AREF(ary, i);
    for (long j = 0; j < i; j++) {
      if (RARRAY_AREF(ary, j) == sym) {
        rb_raise(rb_eArgError,
                 "key_exchanges lists %+" PRIsVALUE " more than once", sym);
      }
    }
    const struct quic_key_exchange *key_exchange = quic_key_exchange_find(sym);
    if (key_exchange == QUIC_X25519MLKEM768)
      quic_require_x25519mlkem768();
    out[i] = key_exchange->algo;
  }
  out[len] = NULL;
}
