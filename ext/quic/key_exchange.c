#include "key_exchange.h"

#include <openssl/err.h>

static ptls_key_exchange_algorithm_t *const quic_classic_key_exchanges[] = {
    &ptls_openssl_x25519,
    &ptls_openssl_secp256r1,
#if PTLS_OPENSSL_HAVE_SECP384R1
    &ptls_openssl_secp384r1,
#endif
};

#define QUIC_CLASSIC_KEY_EXCHANGES                                             \
  (sizeof(quic_classic_key_exchanges) / sizeof(quic_classic_key_exchanges[0]))

_Static_assert(1 + QUIC_CLASSIC_KEY_EXCHANGES <= QUIC_MAX_KEY_EXCHANGES,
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

/* Put the classic key exchanges and the NULL after the first n entries. */
static void quic_key_exchanges_finish(quic_key_exchange_list out, size_t n) {
  for (size_t i = 0; i < QUIC_CLASSIC_KEY_EXCHANGES; i++)
    out[n++] = quic_classic_key_exchanges[i];
  out[n] = NULL;
}

void quic_key_exchanges_usable(quic_key_exchange_list out) {
  size_t n = 0;
#if PTLS_OPENSSL_HAVE_X25519MLKEM768
  if (quic_tls_kex_usable(&ptls_openssl_x25519mlkem768))
    out[n++] = &ptls_openssl_x25519mlkem768;
#endif
  quic_key_exchanges_finish(out, n);
}

void quic_key_exchanges_classic(quic_key_exchange_list out) {
  quic_key_exchanges_finish(out, 0);
}
