#ifndef __BSR_IOCTL_H__
#define __BSR_IOCTL_H__

#include "bsr_log.h"
#ifdef _WIN
#include "windows/ioctl.h"
#ifndef __cplusplus
#include <stdbool.h>
#endif
#else // _LIN
#include "linux/bsr_linux_ioctl.h"
#endif

// add I/O performance degradation simulation
#define SIMUL_PERF_DEGR_FLAG0		0 // disable
#define SIMUL_PERF_DEGR_FLAG1		1 // enable

#define SIMUL_PERF_DELAY_TYPE0		0 // write I/O occurrence
#define SIMUL_PERF_DELAY_TYPE1		1 // Master I/O completion
#define SIMUL_PERF_DELAY_TYPE2		2 // Active log commit
#define SIMUL_PERF_DELAY_TYPE3		3 // bio submit
#define SIMUL_PERF_DELAY_TYPE4		4 // socket send
#define SIMUL_PERF_DELAY_TYPE5		5 // socket receive
#define SIMUL_PERF_DELAY_TYPE6		6 // peer request submit

#define MAX_PANIC_CERT_BUF			40

typedef struct _SIMULATION_PERF_DEGR {
	ULONG 		flag;		    // 0: disable, 1: enable
	ULONG		type;		    // delay Type
	ULONG		delay_time;     // delay time
} SIMULATION_PERF_DEGR, *PSIMULATION_PERF_DEGR;

typedef struct _HANDLER_INFO {
	bool				use;
} HANDLER_INFO, *PHANDLER_INFO;

typedef struct _HANDLER_TIMEOUT_INFO {
	int				timeout;
} HANDLER_TIMEOUT_INFO, *PHANDLER_TIMEOUT_INFO;

typedef struct _WRITE_KERNEL_LOG {
	int level;
	int length;
	char message[MAX_BSRLOG_BUF];
} WRITE_KERNEL_LOG, *PWRITE_KERNEL_LOG;

typedef struct _KERNEL_PANIC_INFO {
	int enable;
	int occurrence_time;
	// as soon as force is set, it causes a system panic.
	int force;
	// saves a string for confirmation in the event of an arbitrary panic.
	char cert[MAX_PANIC_CERT_BUF];
} KERNEL_PANIC_INFO, *PKERNEL_PANIC_INFO;

#define HOLD_STATE_TYPE_UNKNOWN		0
#define HOLD_STATE_TYPE_CONNECT		1
#define HOLD_STATE_TYPE_REPL		2
#define HOLD_STATE_TYPE_DISK		3

typedef struct _HOLD_STATE {
	int type; 
	int state;
} HOLD_STATE, *PHOLD_STATE;

enum bsr_stats_type
{
	BSR_STATS_IO_STAT,
	BSR_STATS_IO_COMPLETE,
	BSR_STATS_IO_PENDING,
	BSR_STATS_AL_STAT,
	BSR_STATS_PEER_REQUEST,
	BSR_STATS_REQUEST,
	BSR_STATS_RESYNC_RATIO,
	BSR_STATS_NETWORK_SPEED,
	BSR_STATS_SEND_BUF,
	BSR_STATS_MEMORY,
	BSR_STATS_ALL_STAT,
};

#define BSR_DEFAULT_STATS_MASK ((1 << BSR_STATS_ALL_STAT) - 1)
#endif