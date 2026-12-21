/*
   bsradm_metadata.c

   This file is part of BSR by Man Technology inc.

   Copyright (C) 2007-2020, Man Technology inc <bsr@mantech.co.kr>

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

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

#include "bsradm.h"
#include "bsrtool_common.h"
#include "bsr_endian.h"
#include "config_flags.h"

/* Capture the previous device UUID before recreating metadata. */
static char *read_device_uuid(const struct cfg_ctx *ctx)
{
	const int size = 4096;
	int pipes[2];
	char *buffer = malloc(size);
	pid_t pid;
	ssize_t n;

	if (!buffer)
		return NULL;
	if (pipe(pipes)) {
		free(buffer);
		return NULL;
	}

	pid = fork();
	if (pid == -1) {
		close(pipes[0]);
		close(pipes[1]);
		free(buffer);
		return NULL;
	}
	if (pid == 0) {
		struct adm_cmd cmd = *ctx->cmd;
		struct cfg_ctx local = *ctx;

		close(pipes[0]);
		if (pipes[1] != STDOUT_FILENO) {
			if (dup2(pipes[1], STDOUT_FILENO) == -1)
				_exit(E_EXEC_ERROR);
			close(pipes[1]);
		}
		cmd.name = "read-dev-uuid";
		local.cmd = &cmd;
		_exit(_adm_bsrmeta(&local, SLEEPS_VERY_LONG | DONT_REPORT_FAILED, NULL));
	}
	close(pipes[1]);
	do {
		n = read(pipes[0], buffer, size - 1);
	} while (n < 0 && errno == EINTR);
	close(pipes[0]);
	while (waitpid(pid, NULL, 0) == -1 && errno == EINTR)
		continue;
	if (n < 0) {
		free(buffer);
		return NULL;
	}
	buffer[n] = '\0';
	return buffer;
}

static bool peer_completely_diskless(struct d_host_info *peer)
{
	struct d_volume *vol;

	for_each_volume(vol, &peer->volumes) {
		if (vol->disk)
			return false;
	}

	return true;
}

int adm_create_md(const struct cfg_ctx *ctx)
{
	uint64_t device_uuid;
	char *previous_uuid;
	int rv, verbose_tmp;
	char *max_peers_str;
	struct d_name *b_opt_max_peers;
	const char *opt_max_peers = "--max-peers=";

	b_opt_max_peers = find_backend_option(opt_max_peers);
	if (b_opt_max_peers) {
		max_peers_str = ssprintf("%s", b_opt_max_peers->name + strlen(opt_max_peers));
	} else {
		struct connection *conn;
		int max_peers = 0;

		set_peer_in_resource(ctx->res, true);

		for_each_connection(conn, &ctx->res->connections) {
			if (conn->ignore)
				continue;
			if (!peer_completely_diskless(conn->peer))
				max_peers++;
		}

		if (max_peers == 0)
			max_peers = 1;

		max_peers_str = ssprintf("%d", max_peers);
	}

	/* bsrmeta does not understand "--max-peers=",
	 * so we drop it from the option list here... */
	if (b_opt_max_peers)
		STAILQ_REMOVE(&backend_options, b_opt_max_peers, d_name, link);

	verbose_tmp = verbose;
	verbose = 0;
	previous_uuid = read_device_uuid(ctx);
	verbose = verbose_tmp;
	if (!previous_uuid) {
		if (b_opt_max_peers)
			insert_head(&backend_options, b_opt_max_peers);
		err("Could not read the previous device UUID.\n");
		return E_EXEC_ERROR;
	}
	device_uuid = strto_u64(previous_uuid, NULL, 16);
	free(previous_uuid);

	/* This is "bsrmeta ... create-md".
	 * It implicitly adds all backend_options to the command line. */
	rv = _adm_bsrmeta(ctx, SLEEPS_VERY_LONG, max_peers_str);
	/* ... now add back "--max-peers=", if any,
	 * in case the caller loops over several volumes. */
	if (b_opt_max_peers)
		insert_head(&backend_options, b_opt_max_peers);

	if (rv || dry_run)
		return rv;

	/* Reuse the device identity if one was recorded on disk. */
	if (!device_uuid)
		get_random_bytes(&device_uuid, sizeof(device_uuid));

	{
		struct adm_cmd local_cmd = *ctx->cmd;
		struct cfg_ctx local_ctx = *ctx;
		struct names old_backend_options;
		char *opt;

		opt = ssprintf(X64(016), device_uuid);
		old_backend_options = backend_options;
		STAILQ_INIT(&backend_options);
		insert_tail(&backend_options, names_from_str(opt));

		local_cmd.name = "write-dev-uuid";
		local_ctx.cmd = &local_cmd;
		local_cmd.bsrsetup_ctx = &wildcard_ctx;
		_adm_bsrmeta(&local_ctx, SLEEPS_VERY_LONG, NULL);

		free_names(&backend_options);
		backend_options = old_backend_options;
	}
	return rv;
}
