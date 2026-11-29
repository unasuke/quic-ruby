#ifndef QUIC_H
#define QUIC_H 1

#include "ruby.h"
#include "ruby/encoding.h"

#include <ngtcp2/ngtcp2.h>
#include <ngtcp2/ngtcp2_crypto.h>
#include <ngtcp2/ngtcp2_crypto_picotls.h>
#include <openssl/crypto.h>
#include <picotls.h>
#include <picotls/openssl.h>

/* picotls disables ptls_openssl_x25519 unless it is built with the patch in
   ext/quic/patches/picotls/. extconf.rb checks the same condition at configure
   time; this catches a prebuilt ports/ tree whose patch was swapped out. */
#if !PTLS_OPENSSL_HAVE_X25519
/* clang-format off */
#error "picotls was built without X25519; is ext/quic/patches/picotls/*.patch applied?"
/* clang-format on */
#endif

extern VALUE rb_mQUIC;
extern VALUE rb_mQUICConnection;
extern VALUE rb_cQUICConnectionClient;
extern VALUE rb_cQUICConnectionServer;

extern VALUE rb_eQUICError;
extern VALUE rb_eQUICErrorProto;
extern VALUE rb_eQUICErrorDropConn;
extern VALUE rb_eQUICErrorRetry;
extern VALUE rb_eQUICErrorClosed;
extern VALUE rb_eQUICErrorCryptoError;
extern VALUE rb_eQUICErrorCertificateVerifyFailed;
extern VALUE rb_eQUICErrorHandshakeTimeout;
extern VALUE rb_eQUICErrorFlowControl;
extern VALUE rb_eQUICErrorUnknown;
extern VALUE rb_eQUICErrorWaitReadable;
extern VALUE rb_eQUICErrorWaitWritable;
extern VALUE rb_eQUICErrorStreamClosed;
extern VALUE rb_eQUICErrorStreamReset;
extern VALUE rb_eQUICErrorNotBound;
extern VALUE rb_eQUICErrorInvalidState;
extern VALUE rb_eQUICErrorVersionNegotiation;

void Init_quic_connection_client(VALUE rb_mQUICConnection);
void Init_quic_connection_server(VALUE rb_mQUICConnection);
void Init_quic_endpoint(VALUE rb_mQUIC);

/* A QUIC::Error subclass instance mapped from an ngtcp2 negative error code,
   with the code in #code. Made, not raised. */
VALUE quic_ngtcp2_error_new(int rv);

/* Raise quic_ngtcp2_error_new(rv). Never returns. */
NORETURN(void quic_raise_ngtcp2_error(int rv));

#endif /* QUIC_H */
