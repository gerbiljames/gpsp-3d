#pragma once

#include <3ds.h>

/* soc:U, shared by the update check and the Archipelago server */
Result net_acquire(void);
void   net_release(void);
