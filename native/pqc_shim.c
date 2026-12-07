/* Thin shim over the pq-crystals reference implementation (ML-DSA-65, DILITHIUM_MODE=3).
 * Exposes FIPS 204 pure verification with a context string, and key generation from a
 * fixed 32-byte seed (xi) by replacing randombytes() with a one-shot fixed source. */
#include <stdint.h>
#include <string.h>
#include "../third_party/dilithium/ref/api.h"
#include "../third_party/dilithium/ref/sign.h"

static uint8_t g_seed[64];
static size_t g_seed_len = 0;

void randombytes(uint8_t *out, size_t outlen) {
  /* Only key generation calls this (signing is not used). Returns the fixed seed. */
  size_t i;
  for (i = 0; i < outlen; i++) out[i] = (i < g_seed_len) ? g_seed[i] : 0;
}

__declspec(dllexport) int shim_pk_bytes(void)  { return CRYPTO_PUBLICKEYBYTES; }
__declspec(dllexport) int shim_sig_bytes(void) { return CRYPTO_BYTES; }

__declspec(dllexport) int shim_verify(const uint8_t *sig, size_t siglen,
                                      const uint8_t *m, size_t mlen,
                                      const uint8_t *ctx, size_t ctxlen,
                                      const uint8_t *pk) {
  return crypto_sign_verify(sig, siglen, m, mlen, ctx, ctxlen, pk);
}

__declspec(dllexport) int shim_keypair_from_seed(const uint8_t seed[32], uint8_t *pk, uint8_t *sk) {
  memcpy(g_seed, seed, 32); g_seed_len = 32;
  int r = crypto_sign_keypair(pk, sk);
  memset(g_seed, 0, sizeof g_seed); g_seed_len = 0;
  return r;
}
