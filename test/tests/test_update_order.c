// SPDX-FileCopyrightText: 2025 Tillitis AB <tillitis.se>
// SPDX-License-Identifier: BSD-2-Clause

// clang-format off
#include <stdarg.h>
#include <stddef.h>
#include <setjmp.h>
#include <stdint.h>
#include <cmocka.h> // cmocka need to be included last
// clang-format on

#include <string.h>

#include "../../verifier/update.h"
#include "../platform/fakesys.h"
#include "../utils/bv_testcert.h"
#include <tkey/syscall.h>

static void test_update_should_call_sys_preload_delete_first(void **state);

int main(void)
{
	const struct CMUnitTest tests[] = {
	    cmocka_unit_test(test_update_should_call_sys_preload_delete_first),
	};

	return cmocka_run_group_tests(tests, NULL, NULL);
}

extern int __real_sys_preload_get_metadata(struct app_metadata *metadata);
int __wrap_sys_preload_get_metadata(struct app_metadata *metadata)
{
	function_called();
	return __real_sys_preload_get_metadata(metadata);
}

extern int __real_sys_preload_erase_app(void);
int __wrap_sys_preload_erase_app(void)
{
	function_called();
	return __real_sys_preload_erase_app();
}

extern int __real_sys_preload_store(uint32_t offset, void *app, size_t len);
int __wrap_sys_preload_store(uint32_t offset, void *app, size_t len)
{
	function_called();
	return __real_sys_preload_store(offset, app, len);
}

extern int __real_sys_preload_set_metadata(struct app_metadata *metadata);
int __wrap_sys_preload_set_metadata(struct app_metadata *metadata)
{
	function_called();
	return __real_sys_preload_set_metadata(metadata);
}

static void test_update_should_call_sys_preload_delete_first(void **state)
{
	const size_t app_size = 200;
	const size_t write_size = 127;
	uint8_t app_buf[1000] = {0};
	uint8_t app_name[16] = {'o', 'r', 'd', 'e', 'r'};
	uint8_t app_digest[32] = {0};
	uint8_t app_signature[64] = {0};
	_Static_assert(app_size < 2 * write_size,
		       "We assume app fits in two writes");
	_Static_assert(sizeof(app_buf) >= app_size,
		       "We assume the buffer holds the app");
	struct update_ctx ctx = {0};

	// Arrange: vendor pubkey installed, and a valid certificate for
	// the app we are about to write.
	memset(app_buf, 0x55, app_size);
	bv_test_digest(app_digest, app_buf, app_size);
	bv_test_sign_cert(app_signature, app_digest, app_name);

	struct app_metadata metadata = {0};
	memcpy(metadata.pubkey, bv_test_pubkey, sizeof(bv_test_pubkey));
	fakesys_preload_set_metadata(&metadata);

	expect_function_call(__wrap_sys_preload_get_metadata);
	expect_function_call(__wrap_sys_preload_set_metadata);
	expect_function_call(__wrap_sys_preload_erase_app);
	expect_function_call(__wrap_sys_preload_store);
	expect_function_call(__wrap_sys_preload_store);
	expect_function_call(__wrap_sys_preload_get_metadata);
	expect_function_call(__wrap_sys_preload_set_metadata);

	// Act and assert the call order:
	// - update_init() reads and clears metadata, and erases the old app
	// - the two writes store the app
	// - update_finalize() reads and commits the final metadata
	assert_int_equal(
	    update_init(&ctx, app_size, app_digest, app_signature, app_name),
	    0);
	assert_int_equal(update_write(&ctx, app_buf, write_size), 0);
	assert_int_equal(update_write(&ctx, app_buf + write_size, write_size),
			 0);
	assert_int_equal(update_finalize(&ctx), 0);

	// The app must have been committed.
	assert_true(fakesys_preload_get_size() == app_size);
}
