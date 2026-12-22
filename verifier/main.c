// SPDX-FileCopyrightText: 2025 Tillitis AB <tillitis.se>
// SPDX-License-Identifier: BSD-2-Clause

#include <monocypher/monocypher-ed25519.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <tkey/assert.h>
#include <tkey/debug.h>
#include <tkey/led.h>
#include <tkey/lib.h>
#include <tkey/name_version.h>
#include <tkey/platform.h>
#include <tkey/proto.h>
#include <tkey/syscall.h>
#include <tkey/timer.h>
#include <tkey/tk1_mem.h>

#include "app_proto.h"
#include "bv_nad.h"
#include "libsodium_crypto_core_ed25519.h"
#include "mac.h"
#include "pubkey.h"
#include "update.h"
#include "util.h"
#include "verify.h"

// clang-format off
static volatile uint32_t *app_addr      = (volatile uint32_t *) TK1_MMIO_TK1_APP_ADDR;
static volatile uint32_t *app_size      = (volatile uint32_t *) TK1_MMIO_TK1_APP_SIZE;
static volatile uint32_t *cpu_mon_ctrl  = (volatile uint32_t *) TK1_MMIO_TK1_CPU_MON_CTRL;
static volatile uint32_t *cpu_mon_first = (volatile uint32_t *) TK1_MMIO_TK1_CPU_MON_FIRST;
static volatile uint32_t *cpu_mon_last  = (volatile uint32_t *) TK1_MMIO_TK1_CPU_MON_LAST;
static volatile uint32_t *ver		= (volatile uint32_t *) TK1_MMIO_TK1_VERSION;
// clang-format on

#define CHUNK_PAYLOAD_LEN (CMDLEN_MAXBYTES - 1)

// Opt in for advanced users that want to enable erasure of data area0
#if defined(ERASE_INCLUDE_AREA0)
#define ERASE_AREA_START 0
#else
#define ERASE_AREA_START 1
#endif

#define ERASE_AREA_STOP 4

// clang-format off
struct name_version name_version = {
    .app_name0 = "tk1 ",
    .app_name1 = "bver",
    .app_version = 1,
    /* .platform_version set in main() from TK1_MMIO_TK1_VERSION */
};
// clang-format on

// read_command takes a frame header and a command to fill in after
// parsing. It returns 0 on success.
static int read_command(struct frame_header *hdr, uint8_t *cmd)
{
	uint8_t in = 0;
	uint8_t available = 0;
	enum ioend endpoint = IO_NONE;

	memset(hdr, 0, sizeof(struct frame_header));
	memset(cmd, 0, CMDLEN_MAXBYTES);

	if (readselect(IO_CDC, false, &endpoint, &available) < 0) {
		debug_puts("verifier: readselect errror");
		return -1;
	}

	if (read(IO_CDC, &in, 1, 1) < 0) {
		return -1;
	}

	if (frame_parse_hdr(in, hdr) == -1) {
		debug_puts("verifier: Couldn't parse header\n");
		return -1;
	}

	for (uint8_t n = 0; n < hdr->len;) {
		if (readselect(IO_CDC, false, &endpoint, &available) < 0) {
			debug_puts("verifier: readselect errror");
			return -1;
		}

		// Read as much as is available from what
		// remains
		if (available > hdr->len - n) {
			available = hdr->len - n;
		}

		debug_puts("verifier: reading ");
		debug_putinthex(available);
		debug_lf();

		int nbytes =
		    read(IO_CDC, &cmd[n], CMDLEN_MAXBYTES - n, available);
		if (nbytes < 0) {
			debug_puts("verifier: read: buffer overrun\n");

			return -1;
		}

		n += nbytes;
	}

	// Well-behaved apps are supposed to check for a client
	// attempting to probe for firmware. In that case destination
	// is firmware and we just reply NOK, discarding all bytes
	// already read.
	if (hdr->f_domain == DST_FW) {
		appreply_nok(*hdr);
		debug_puts("verifier: Responded NOK to message meant for fw\n");
		cmd[0] = CMD_FW_PROBE;

		return 0;
	}

	// Is it for us? If not, return error after having discarded
	// all bytes.
	if (hdr->f_domain != DST_SW) {
		debug_puts(
		    "verifier: Message not meant for app. f_domain was 0x");
		debug_puthex(hdr->f_domain);
		debug_lf();

		return -1;
	}

	return 0;
}

enum state {
	STATE_STARTED = 0,
	STATE_VERIFY_FLASH,
	STATE_INIT_WAIT_FOR_COMMAND,
	STATE_WAIT_FOR_COMMAND,
	STATE_WAIT_FOR_APP_CHUNK,
};

struct vendor_ctx {
	uint8_t pubkey[32];
	bool pubkey_set;
};

struct context {
	struct update_ctx update_ctx;
	struct vendor_ctx vendor_ctx;
};

static enum state started(void)
{
	enum state state = STATE_STARTED;
	uint8_t next_app_data[RESET_DATA_SIZE] = {0};

	if (sys_get_reset_data(next_app_data) != 0) {
		assert(1 == 2);
	}

	if (next_app_data[0] == BV_NAD_WAIT_FOR_COMMAND) {
		state = STATE_INIT_WAIT_FOR_COMMAND;
	} else {
		state = STATE_VERIFY_FLASH;
	}

	return state;
}

void reset(uint32_t type, uint8_t next_app_data[126])
{

	struct reset rst = {0};
	rst.type = type;
	memcpy(rst.next_app_data, next_app_data, 126);

	sys_reset(&rst, 126);
}

static enum state verify_flash(void)
{
	struct app_metadata metadata = {0};

	if (sys_preload_get_metadata(&metadata) != 0) {
		debug_puts("verifier:"
			   " sys_preload_get_metadata failed\n");
		assert(1 == 2);
	}

	if (!mac_verify(&metadata)) {
		debug_puts("verifier:"
			   " mac_verify failed\n");
		assert(1 == 2);
	}

	// Do we have an app to start?
	if (metadata.size != 0) {
		reset_if_verified(metadata.pubkey, metadata.name,
				  START_FLASH1_VER, metadata.digest,
				  metadata.signature, true);
	}

	signal_issue();

	return STATE_INIT_WAIT_FOR_COMMAND;
}

static void wait_for_app_chunk(struct context *ctx)
{
	struct packet pkt = {0};
	uint8_t rsp[CMDLEN_MAXBYTES] = {0}; // Response

	assert(ctx != NULL);

	if (read_command(&pkt.hdr, pkt.cmd) != 0) {
		debug_puts("verifier: read_command returned != 0!\n");
		assert(1 == 2);
	}

	switch (pkt.cmd[0]) {
	case CMD_UPDATE_APP_CHUNK:
		// Bad length
		if (pkt.hdr.len != CMDLEN_MAXBYTES) {
			assert(1 == 2);
		}

		if (update_write(&ctx->update_ctx, &pkt.cmd[1],
				 CHUNK_PAYLOAD_LEN) != 0) {
			rsp[0] = FRAME_STATUS_NOK;
			appreply(pkt.hdr, CMD_UPDATE_APP_CHUNK, rsp);
			assert(1 == 2);
		}

		if (update_app_is_written(&ctx->update_ctx)) {
			if (update_finalize(&ctx->update_ctx) != 0) {
				rsp[0] = FRAME_STATUS_NOK;
				appreply(pkt.hdr, CMD_UPDATE_APP_CHUNK, rsp);
				assert(1 == 2);
			}

			rsp[0] = FRAME_STATUS_OK;
			appreply(pkt.hdr, CMD_UPDATE_APP_CHUNK, rsp);

			struct reset rst = {0};
			rst.type = START_FLASH0;
			rst.next_app_data[0] = BV_NAD_BOOT_APP_1;
			sys_reset(&rst, 1);
		}

		rsp[0] = FRAME_STATUS_OK;
		appreply(pkt.hdr, CMD_UPDATE_APP_CHUNK, rsp);

		break;

	default:
		assert(1 == 2);
	}
}

enum state wait_for_command(enum state state, struct context *ctx)
{
	struct packet pkt = {0};
	uint8_t rsp[CMDLEN_MAXBYTES] = {0}; // Response

	assert(ctx != NULL);

	if (read_command(&pkt.hdr, pkt.cmd) != 0) {
		debug_puts("read_command returned != 0!\n");
		assert(1 == 2);
	}

	// Smallest possible payload length (cmd) is 1 byte.
	switch (pkt.cmd[0]) {
	case CMD_FW_PROBE:
		// Firmware probe. Allowed in this protocol state.
		// State unchanged.
		break;

	case CMD_ERASE_AREAS:
		if (pkt.hdr.len != 1) {
			// Bad length
			assert(1 == 2);
		}

		if (!user_is_present(3)) {
			rsp[0] = FRAME_STATUS_NOK;
			appreply(pkt.hdr, CMD_ERASE_AREAS, rsp);
			break;
		}

		for (uint8_t i = ERASE_AREA_START; i < ERASE_AREA_STOP; i++) {
			if (sys_erase_area(i) != 0) {
				debug_puts("verifier:"
					   " sys_erase_areas failed\n");
				rsp[0] = FRAME_STATUS_NOK;
				appreply(pkt.hdr, CMD_ERASE_AREAS, rsp);
				assert(1 == 2);
			}
		}

		rsp[0] = FRAME_STATUS_OK;
		appreply(pkt.hdr, CMD_ERASE_AREAS, rsp);

		break;

	case CMD_GET_NAMEVERSION:
		if (pkt.hdr.len != 1) {
			// Bad length
			assert(1 == 2);
		}

		serialize_name_version(rsp, &name_version);
		appreply(pkt.hdr, CMD_GET_NAMEVERSION, rsp);

		break;

	case CMD_GET_PUBKEY:
		if (pkt.hdr.len != 1) {
			// Bad length
			assert(1 == 2);
		}

		struct app_metadata metadata = {0};

		if (sys_preload_get_metadata(&metadata) != 0) {
			debug_puts("verifier:"
				   " sys_preload_get_metadata failed\n");
			rsp[0] = FRAME_STATUS_NOK;
			appreply(pkt.hdr, CMD_GET_PUBKEY, rsp);
			assert(1 == 2);
		}

		if (!mac_verify(&metadata)) {
			debug_puts("verifier:"
				   " mac_verify failed\n");
			rsp[0] = FRAME_STATUS_NOK;
			appreply(pkt.hdr, CMD_GET_PUBKEY, rsp);
			assert(1 == 2);
		}

		rsp[0] = FRAME_STATUS_OK;
		memcpy_s(rsp + 1, sizeof(rsp) - 1, metadata.pubkey,
			 sizeof(metadata.pubkey));
		appreply(pkt.hdr, CMD_GET_PUBKEY, rsp);

		break;

	case CMD_STORE_PUBKEY:
		store_pubkey(pkt);
		break;

	case CMD_SET_PUBKEY:
		if (pkt.hdr.len != 128) {
			// Bad length
			assert(1 == 2);
		}

		// Check that the supplied pubkey (pkt.cmd[1]) represents a
		// valid point on the Ed25519 elliptic curve
		if (crypto_core_ed25519_is_valid_point(&pkt.cmd[1]) != 1) {
			debug_puts("verifier: pubkey validation failed\n");
			rsp[0] = FRAME_STATUS_NOK;
			appreply(pkt.hdr, CMD_SET_PUBKEY, rsp);
			assert(1 == 2);
		}

		memcpy(ctx->vendor_ctx.pubkey, &pkt.cmd[1], 32);
		ctx->vendor_ctx.pubkey_set = true;

		rsp[0] = FRAME_STATUS_OK;
		appreply(pkt.hdr, CMD_SET_PUBKEY, rsp);

		break;

	case CMD_VERIFY: {
		if (pkt.hdr.len != 128) {
			// Bad length
			assert(1 == 2);
		}

		uint8_t *app_digest = &pkt.cmd[1];
		uint8_t *app_signature = &pkt.cmd[33];
		uint8_t *app_name = &pkt.cmd[97];
		bool installable = pkt.cmd[113] == 0x01 ? true : false;

		if (ctx->vendor_ctx.pubkey_set) {
			reset_if_verified(ctx->vendor_ctx.pubkey, app_name,
					  START_CLIENT_VER, app_digest,
					  app_signature, installable);
		}

		// Pubkey is expected to be set and reset_if_verified()
		// should only return if we didn't reset.
		assert(1 == 2);

		break;
	}

	case CMD_RESET:
		if (pkt.hdr.len != 128) {
			assert(1 == 2);
		}

		uint8_t *p_next_app_data = pkt.cmd + 2;
		reset(pkt.cmd[1], p_next_app_data);

		assert(1 == 2);

		break;

	case CMD_UPDATE_APP_INIT: {
		uint32_t app_size = 0;

		// Bad length
		if (pkt.hdr.len != CMDLEN_MAXBYTES) {
			assert(1 == 2);
		}

		if (!user_is_present(3)) {
			rsp[0] = FRAME_STATUS_NOK;
			appreply(pkt.hdr, CMD_UPDATE_APP_INIT, rsp);
			break;
		}

		// size, digest, signature
		// cmd[1..4] contains the size.
		app_size = pkt.cmd[1] + (pkt.cmd[2] << 8) + (pkt.cmd[3] << 16) +
			   (pkt.cmd[4] << 24);
		uint8_t *app_digest = &pkt.cmd[5];
		uint8_t *app_signature = &pkt.cmd[37];
		uint8_t *app_name = &pkt.cmd[101];

		if (update_init(&ctx->update_ctx, app_size, app_digest,
				app_signature, app_name) != 0) {
			rsp[0] = FRAME_STATUS_NOK;
			appreply(pkt.hdr, CMD_UPDATE_APP_INIT, rsp);
			assert(1 == 2);
		}

		rsp[0] = FRAME_STATUS_OK;
		appreply(pkt.hdr, CMD_UPDATE_APP_INIT, rsp);

		state = STATE_WAIT_FOR_APP_CHUNK;
		break;
	}

	default:
		// WTF?
		assert(1 == 2);
		break;
	}

	return state;
}

int main(void)
{
	led_indicate_busy(APP_LED_COLOR);

#if defined(TKEY_DEBUG)
	config_endpoints(IO_DEBUG);
	// If we don't wait here the first debug messages will be dropped
	timer_wait(1);
#endif
	debug_puts("verifier");
	debug_lf();

	struct context ctx = {0};
	enum state state = STATE_STARTED;
#ifdef BOOT_INTO_WAIT_FOR_COMMAND
	state = STATE_INIT_WAIT_FOR_COMMAND;
#endif

	// Use Execution Monitor on RAM after app
	*cpu_mon_first = *app_addr + *app_size;
	*cpu_mon_last = TK1_RAM_BASE + TK1_RAM_SIZE;
	*cpu_mon_ctrl = 1;

	if (*ver < TKEY_VERSION_CASTOR) {
		assert(1 == 2); // Earlier versions not supported
	}

	memcpy(&name_version.platform_version, (const void *)ver, 4);

	for (;;) {
		switch (state) {
		case STATE_STARTED:
			state = started();
			break;

		case STATE_VERIFY_FLASH: {

			debug_puts("verifier: STATE_VERIFY_FLASH\n");
			state = verify_flash();
			break;
		}

		case STATE_INIT_WAIT_FOR_COMMAND:
#if defined(TKEY_DEBUG)
			config_endpoints(IO_CDC | IO_DEBUG);
#else

			config_endpoints(IO_CDC);
#endif
			state = STATE_WAIT_FOR_COMMAND;
			break;

		case STATE_WAIT_FOR_COMMAND:
			debug_puts("verifier: STATE_WAIT_FOR_COMMAND\n");
			state = wait_for_command(state, &ctx);
			break;

		case STATE_WAIT_FOR_APP_CHUNK:
			wait_for_app_chunk(&ctx);
			break;
		}
	}
}
