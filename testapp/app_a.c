// SPDX-FileCopyrightText: 2025 Tillitis AB <tillitis.se>
// SPDX-License-Identifier: BSD-2-Clause

#include <stdint.h>
#include <tkey/led.h>
#include <tkey/name_version.h>

const uint8_t app_led_color = LED_BLUE | LED_GREEN;
// clang-format off
struct name_version name_version = {
    .app_name0 = "tk1 ",
    .app_name1 = "appA",
    .app_version = 0,
    /* .platform_version set in main() from TK1_MMIO_TK1_VERSION */
};
// clang-format on
