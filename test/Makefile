CC = clang

LIBDIR = ../tkey-libs
APPDIR = ../verifier

CMOCKA_CONFIG = \
	-DHAVE_MALLOC_H \
	-DHAVE_INTTYPES_H \
	-DHAVE_SIGNAL_H \
	-DHAVE_STRINGS_H \

CFLAGS = \
	-static -std=gnu99 -O2 -g -Wall -Werror=implicit-function-declaration \
	-Wno-incompatible-library-redeclaration \
	-I lib/cmocka/include -I $(LIBDIR) -I $(LIBDIR)/include \
	$(CMOCKA_CONFIG) \

# Use own CFLAGS for cmocka to build with host's include files.
CMOCKA_CFLAGS = \
	-static -std=gnu99 -O2 -g -Wall -Werror=implicit-function-declaration \
	-Wno-incompatible-library-redeclaration \
	-I lib/cmocka/include \
	$(CMOCKA_CONFIG) \

LDFLAGS += \
	   -Wl,--wrap=sys_reset

TEST_CFILES= \
	lib/cmocka/src/cmocka.o \
	platform/assert_halt.c \
	platform/fakesys.c \
	platform/fakemac.c \
	$(LIBDIR)/libcommon/lib.c \
	$(LIBDIR)/monocypher/monocypher.c \
	$(LIBDIR)/monocypher/monocypher-ed25519.c \
	$(LIBDIR)/blake2s/blake2s.c

all: tests/test_mac tests/test_pubkey tests/test_update tests/test_update_order tests/test_verify

test: tests/test_mac tests/test_pubkey tests/test_update tests/test_update_order tests/test_verify
	./tests/test_mac
	./tests/test_pubkey
	./tests/test_update
	./tests/test_update_order
	./tests/test_verify

lib/cmocka/src/cmocka.o: lib/cmocka/src/cmocka.c
	$(CC) $(CMOCKA_CFLAGS) -c lib/cmocka/src/cmocka.c -o lib/cmocka/src/cmocka.o

TEST_UPDATE_CFILES = tests/test_update.c utils/bv_testcert.c $(TEST_CFILES) $(APPDIR)/update.c
tests/test_update: $(TEST_UPDATE_CFILES) Makefile
	$(CC) $(CFLAGS) $(TEST_UPDATE_CFILES) $(LDFLAGS) -o $@

TEST_UPDATE_ORDER_CFILES = tests/test_update_order.c utils/bv_testcert.c $(TEST_CFILES) $(APPDIR)/update.c
tests/test_update_order: LDFLAGS += -Wl,--wrap=sys_preload_erase_app
tests/test_update_order: LDFLAGS += -Wl,--wrap=sys_preload_store
tests/test_update_order: LDFLAGS += -Wl,--wrap=sys_preload_set_metadata
tests/test_update_order: LDFLAGS += -Wl,--wrap=sys_preload_get_metadata
tests/test_update_order: $(TEST_UPDATE_ORDER_CFILES) Makefile
	$(CC) $(CFLAGS) $(TEST_UPDATE_ORDER_CFILES) $(LDFLAGS) -o $@

TEST_VERIFY_CFILES = tests/test_verify.c $(TEST_CFILES) $(APPDIR)/verify.c
tests/test_verify: $(TEST_VERIFY_CFILES) Makefile
	$(CC) $(CFLAGS) $(TEST_VERIFY_CFILES) $(LDFLAGS) -o $@


TEST_MAC_CFILES = lib/cmocka/src/cmocka.o \
		  platform/assert_halt.c \
		  tests/test_mac.c \
		  $(LIBDIR)/blake2s/blake2s.c \
		  $(LIBDIR)/libcommon/lib.c \
		  $(APPDIR)/mac.c 
tests/test_mac: $(TEST_MAC_CFILES) Makefile
	$(CC) $(CFLAGS) $(TEST_MAC_CFILES) $(LDFLAGS) -o $@

LIBSODIUMDIR= ../crypto/libsodium

TEST_PUBKEY_CFILES = \
			tests/test_pubkey.c \
			$(LIBSODIUMDIR)/src/libsodium_core_ed25519.c \
			$(LIBSODIUMDIR)/src/libsodium_ed25519_ref10.c \
			$(LIBSODIUMDIR)/src/libsodium_utils.c \
			$(TEST_CFILES) \
			$(APPDIR)/pubkey.c

tests/test_pubkey: LDFLAGS += -Wl,--wrap=sys_preload_set_metadata
tests/test_pubkey: LDFLAGS += -Wl,--wrap=user_is_present
tests/test_pubkey: LDFLAGS += -Wl,--wrap=appreply
tests/test_pubkey: $(TEST_PUBKEY_CFILES) Makefile
	$(CC) $(CFLAGS) $(TEST_PUBKEY_CFILES) $(LDFLAGS) -I $(LIBSODIUMDIR)/inc -o $@

FMTFILES=tests/*.[ch] platform/*.[ch] utils/*.[ch]
.PHONY: fmt
fmt:
	clang-format --dry-run --ferror-limit=0 $(FMTFILES)
	clang-format --verbose -i $(FMTFILES)
.PHONY: checkfmt
checkfmt:
	clang-format --dry-run --ferror-limit=0 --Werror $(FMTFILES)

.PHONY: clean
clean:
	rm -f tests/test_mac
	rm -f tests/test_pubkey
	rm -f tests/test_update
	rm -f tests/test_update_order
	rm -f tests/test_verify
	rm -f lib/cmocka/src/cmocka.o
