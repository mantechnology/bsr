/*
  bsr_config.h
  BSR's compile time configuration.

  bsr is free software; you can redistribute it and/or modify
  it under the terms of the GNU General Public License as published by
  the Free Software Foundation; either version 2, or (at your option)
  any later version.

  bsr is distributed in the hope that it will be useful,
  but WITHOUT ANY WARRANTY; without even the implied warranty of
  MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
  GNU General Public License for more details.

  You should have received a copy of the GNU General Public License
  along with bsr; see the file COPYING.  If not, write to
  the Free Software Foundation, 675 Mass Ave, Cambridge, MA 02139, USA.
*/

#ifndef BSR_CONFIG_H
#define BSR_CONFIG_H

extern const char *bsr_buildtag(void);

/* Necessary to build the external module against >= Linux-2.6.33 */
#ifdef REL_VERSION
#undef REL_VERSION
#undef API_VERSION
#undef PRO_VERSION_MIN
#undef PRO_VERSION_MAX
#endif

/* End of external module for 2.6.33 stuff */

#define TAG_VERSION "1.7.16.0(2026.12.7)"
#define REL_VERSION "1.7.16.0"
#define PRO_VERSION_MIN 86
// protocol version 112 starts to support fast invalidate(remote)
// protocol version 113 remove association to act_log and resync_lru
// protocol version 114 starts to support fast verify
// protocol version 115
// protocol version 116 starts to support AL OOS
// protocol version 117 node check is also performed on the meta stream at connection.
// protocol version 118
// protocol version 119 supports UUID ACK loss recovery.
// PRO_VERSION_MAX is the maximum version allowed. If the protocol is changed or the feature is incompatible with the sub-version, you must increase that version.
/* integrity-safe WRITE_ZEROES with fallback for older peers. */
#define PRO_VERSION_MAX 120

#ifndef __CHECKER__   /* for a sparse run, we need all STATICs */
#define DBG_ALL_SYMBOLS /* no static functs, improves quality of OOPS traces */
#endif

/* Dump all cstate changes */
#define DUMP_MD 2

/* some extra checks
#define PARANOIA
 */

/* Enable fault insertion code */
#ifndef CONFIG_BSR_FAULT_INJECTION
#define CONFIG_BSR_FAULT_INJECTION 1
#endif

/* CONFIG_KREF_DEBUG has to be enabled in Kbuild */
#ifdef _LIN
#ifdef __KERNEL__
#include "compat.h"
#endif
#endif
#endif
