// SPDX-FileCopyrightText: 2026 Tillitis AB <tillitis.se>
// SPDX-License-Identifier: BSD-2-Clause

// Test helper for generating valid vendor distribution certificates
// (over BLAKE2s(app digest || app name || installable)) using the
// test seed documented in tests/test_update.c.

#ifndef BV_TESTCERT_H
#define BV_TESTCERT_H

#include <stddef.h>
#include <stdint.h>

// Seed of the test vendor private key. The matching public key is
// bv_test_pubkey.
extern const uint8_t bv_test_seed[32];

// Public key matching bv_test_seed:
//   9b62773323ef41a11834824194e55164
//   d325eb9cdcc10ddda7d10ade4fbd8f6d
extern const uint8_t bv_test_pubkey[32];

// Signs the installable distribution message
// BLAKE2s(app_digest || app_name || {BV_SIG_FLAG_INSTALLABLE, 0})
// with the test vendor key, filling out_sig.
void bv_test_sign_cert(uint8_t out_sig[64], const uint8_t app_digest[32],
		       const uint8_t app_name[16]);

// Computes BLAKE2s digest over data into out_digest.
void bv_test_digest(uint8_t out_digest[32], const void *data, size_t len);

#endif
