// SPDX-FileCopyrightText: 2026 Tillitis AB <tillitis.se>
// SPDX-License-Identifier: BSD-2-Clause

// Test helper for generating valid vendor distribution certificates
// (over BLAKE2s(app digest || app name || installable)) using the
// test seed documented in tests/test_update.c.

#include <blake2s/blake2s.h>
#include <monocypher/monocypher-ed25519.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include "../../verifier/verify.h"
#include "bv_testcert.h"

// Private key seed used in these tests:
//   000102030405060708090a0b0c0d0e0f
//   000102030405060708090a0b0c0d0e0f
const uint8_t bv_test_seed[32] = {
    0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
    0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f,
    0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
    0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f,
};

// Public key matching bv_test_seed:
//   9b62773323ef41a11834824194e55164
//   d325eb9cdcc10ddda7d10ade4fbd8f6d
const uint8_t bv_test_pubkey[32] = {
    0x9b, 0x62, 0x77, 0x33, 0x23, 0xef, 0x41, 0xa1,
    0x18, 0x34, 0x82, 0x41, 0x94, 0xe5, 0x51, 0x64,
    0xd3, 0x25, 0xeb, 0x9c, 0xdc, 0xc1, 0x0d, 0xdd,
    0xa7, 0xd1, 0x0a, 0xde, 0x4f, 0xbd, 0x8f, 0x6d,
};

// Signs the installable distribution message
// BLAKE2s(app_digest || app_name || {BV_SIG_FLAG_INSTALLABLE, 0})
// with the test vendor key, filling out_sig.
void bv_test_sign_cert(uint8_t out_sig[64], const uint8_t app_digest[32],
		       const uint8_t app_name[16])
{
	uint8_t secret_key[64] = {0};
	uint8_t public_key[32] = {0};
	uint8_t seed[32] = {0};
	uint8_t msg[32] = {0};
	const uint8_t flags[2] = {BV_SIG_FLAG_INSTALLABLE, 0x00};

	blake2s_ctx b2s_ctx;

	(void)blake2s_init(&b2s_ctx, 32, NULL, 0);
	blake2s_update(&b2s_ctx, app_digest, 32);
	blake2s_update(&b2s_ctx, app_name, 16);
	blake2s_update(&b2s_ctx, flags, sizeof(flags));
	blake2s_final(&b2s_ctx, msg);

	memcpy(seed, bv_test_seed, sizeof(seed));
	crypto_ed25519_key_pair(secret_key, public_key, seed);
	crypto_ed25519_sign(out_sig, secret_key, msg, sizeof(msg));

	memset(secret_key, 0, sizeof(secret_key));
	memset(seed, 0, sizeof(seed));
}

// Computes BLAKE2s digest over data into out_digest.
void bv_test_digest(uint8_t out_digest[32], const void *data, size_t len)
{
	(void)blake2s(out_digest, 32, NULL, 0, data, len);
}
