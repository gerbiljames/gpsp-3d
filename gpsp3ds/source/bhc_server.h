#pragma once

#include <stdbool.h>
#include <stddef.h>

/* Archipelago's BizHawk Client protocol. Networking and JSON run on their own
 * thread; memory requests run on the main thread between frames. */
void bhc_start(void);
void bhc_stop(void);
void bhc_frame(void);
bool bhc_running(void);
void bhc_status(char *out, size_t n);
void bhc_message(char *out, size_t n);
