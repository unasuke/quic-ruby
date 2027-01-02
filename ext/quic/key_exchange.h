#ifndef QUIC_KEY_EXCHANGE_H
#define QUIC_KEY_EXCHANGE_H 1

#include "quic.h"

/* X25519MLKEM768, X25519, secp256r1 and secp384r1. */
#define QUIC_MAX_KEY_EXCHANGES 4

/* Key exchanges in order of preference and a NULL, as
   ptls_context_t.key_exchanges takes them. */
typedef ptls_key_exchange_algorithm_t
    *quic_key_exchange_list[QUIC_MAX_KEY_EXCHANGES + 1];

/* Fill out with every key exchange, X25519MLKEM768 first and only if libcrypto
   can run it, which is tried on each call. Calls nothing of Ruby's. */
void quic_key_exchanges_usable(quic_key_exchange_list out);

/* Fill out with all but X25519MLKEM768. X25519 comes first: picotls sends a
   key share only for the first entry and offers the others in
   supported_groups, which a server reaches with a HelloRetryRequest. */
void quic_key_exchanges_classic(quic_key_exchange_list out);

/* Fill out from ary, Settings#key_exchanges when it is not nil. Raises
   ArgumentError unless it is a non-empty Array of their names as Symbols,
   without duplicates and without an X25519MLKEM768 libcrypto cannot run. */
void quic_key_exchanges_read(VALUE ary, quic_key_exchange_list out);

#endif /* QUIC_KEY_EXCHANGE_H */
