/*
   bsradm_dump.c

   This file is part of BSR by Man Technology inc.

   Copyright (C) 2007-2020, Man Technology inc <bsr@mantech.co.kr>.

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
#include <string.h>
#include <stdlib.h>

#include "bsradm.h"
#include "bsr.h"
#include "config_flags.h"
#include "bsrtool_common.h"

static int indent = 0;
#define INDENT_WIDTH 4
#define BFMT  "%s;\n"
#define IPV4FMT "%-16s %s %s:%s%s"
#define IPV6FMT "%-16s %s [%s]:%s%s"
#define MDISK "%-16s %s;\n"
#define MDISKI "%-16s %s [%s];\n"
#define printI(fmt, args... ) printf("%*s" fmt,INDENT_WIDTH * indent,"" , ## args )
#define printA(name, val ) \
	printf("%*s%*s %3s;\n", \
	  INDENT_WIDTH * indent,"" , \
	  -24+INDENT_WIDTH * indent, \
	  name, val )

static void dump_options(char *name, struct options *options);

static void __dump_options(struct options *options)
{
	struct d_option *option;

	STAILQ_FOREACH(option, options, link) {
		if (option->value)
			printA(option->name,
			       option->is_escaped ? option->value : esc(option->
									value));
		else
			printI(BFMT, option->name);
	}
}

static void dump_options2(char *name, struct options *options,
			  void(*within)(struct options *), struct options *ctx)
{

	if (STAILQ_EMPTY(options) && (!ctx || (ctx && STAILQ_EMPTY(ctx))))
		return;

	printI("%s {\n", name);
	++indent;
	__dump_options(options);
	if (within)
		within(ctx);
	--indent;
	printI("}\n");
}

static void dump_peer_device_options(struct options *options)
{
	if (!STAILQ_EMPTY(options)) {
		/* printI("# peer device options:\n"); */
		__dump_options(options);
	}
}


static void dump_node_options(struct options *options)
{
	if (!STAILQ_EMPTY(options)) {
		/* printI("# node options:\n"); */
		__dump_options(options);
	}
}

static void dump_options(char *name, struct options *options)
{
	dump_options2(name, options, NULL, NULL);
}

/* Serialize the effective userdata tree for the runtime resource options.
 * All tokens are quoted, so reserved words and duplicate keys keep their meaning.
 */
static int userdata_append(char **cursor, size_t *left, const char *text)
{
	size_t len = strlen(text);

	if (len >= *left)
		return -1;
	memcpy(*cursor, text, len + 1);
	*cursor += len;
	*left -= len;
	return 0;
}

static int userdata_quote(char **cursor, size_t *left, const char *text)
{
	if (userdata_append(cursor, left, "\""))
		return -1;
	for (; *text; text++) {
		char ch[2] = { *text, 0 };

		if ((*text == '\\' || *text == '"') &&
		    userdata_append(cursor, left, "\\"))
			return -1;
		if (userdata_append(cursor, left, ch))
			return -1;
	}
	return userdata_append(cursor, left, "\"");
}

static int serialize_userdata_entries(struct options *options,
				      char **cursor, size_t *left)
{
	struct d_option *option;

	STAILQ_FOREACH(option, options, link) {
		if (userdata_quote(cursor, left, option->name))
			return -1;
		if (option->children) {
			if (userdata_append(cursor, left, " {") ||
			    serialize_userdata_entries(option->children, cursor, left) ||
			    userdata_append(cursor, left, "} "))
				return -1;
		} else {
			if (option->value &&
			    (userdata_append(cursor, left, " ") ||
			     userdata_quote(cursor, left, option->value)))
				return -1;
			if (userdata_append(cursor, left, "; "))
				return -1;
		}
	}
	return 0;
}

char *serialize_userdata(struct options *options)
{
	char *buffer = malloc(BSR_USERDATA_SIZE);
	char *cursor = buffer;
	size_t left = BSR_USERDATA_SIZE;

	if (!buffer) {
		err("malloc: %m\n");
		exit(E_EXEC_ERROR);
	}
	buffer[0] = 0;
	if (serialize_userdata_entries(options, &cursor, &left)) {
		err("userdata exceeds the runtime limit of %u bytes\n",
		    (unsigned int)BSR_USERDATA_SIZE - 1);
		free(buffer);
		exit(E_CONFIG_INVALID);
	}
	if (!userdata_is_valid(buffer)) {
		err("userdata cannot be represented in runtime configuration\n");
		free(buffer);
		exit(E_CONFIG_INVALID);
	}
	return buffer;
}

static void dump_userdata_entries(struct options *options)
{
	struct d_option *option;

	STAILQ_FOREACH(option, options, link) {
		if (option->children) {
			printI("%s {\n", option->name);
			++indent;
			dump_userdata_entries(option->children);
			--indent;
			printI("}\n");
		} else if (option->value) {
			printI("%s \"%s\";\n", option->name,
			       option->is_escaped ? option->value : esc(option->value));
		} else {
			printI(BFMT, option->name);
		}
	}
}

static void dump_userdata(char *name, struct options *options)
{
	if (STAILQ_EMPTY(options))
		return;

	printI("%s {\n", name);
	++indent;
	dump_userdata_entries(options);
	--indent;
	printI("}\n");
}

static void dump_proxy_plugins(struct options *options)
{
	dump_options("plugin", options);
}

void dump_global_info()
{
	static const char * const yes_no_ask[] = {
		[UC_YES] = "yes",
		[UC_NO] = "no",
		[UC_ASK] = "ask",
	};
	if (!global_options.minor_count
	    && !global_options.disable_ip_verification
	    && global_options.dialog_refresh == 1
	    && global_options.usage_count == UC_ASK
		&& !global_options.hostname
	    && !verbose)
		return;
	printI("global {\n");
	++indent;
	if (global_options.disable_ip_verification)
		printI("disable-ip-verification;\n");
	if (global_options.minor_count)
		printI("minor-count %i;\n", global_options.minor_count);
	if (global_options.dialog_refresh != 1)
		printI("dialog-refresh %i;\n", global_options.dialog_refresh);
	if (global_options.usage_count != UC_ASK)
		printI("usage-count %s;\n", yes_no_ask[global_options.usage_count]);
	if (global_options.hostname)
		printI("hostname %s;\n", global_options.hostname);
	--indent;
	printI("}\n\n");
}

static void fake_startup_options(struct d_resource *res);

static void dump_common_info()
{
	if (!common)
		return;
	printI("common {\n");
	++indent;

	fake_startup_options(common);
	dump_options2("options", &common->res_options,
			dump_node_options, &common->node_options);
	dump_options("net", &common->net_options);
	dump_options2("disk", &common->disk_options,
		      dump_peer_device_options, &common->pd_options);
	dump_options("startup", &common->startup_options);
	dump_options2("proxy", &common->proxy_options,
			dump_proxy_plugins, &common->proxy_plugins);
	dump_options("handlers", &common->handlers);
	dump_userdata("userdata", &common->userdata);
	--indent;
	printf("}\n\n");
}

static void dump_address(char *name, struct d_address *address, char *postfix)
{
	if (!strcmp(address->af, "ipv6"))
		printI(IPV6FMT, name, address->af, address->addr, address->port, postfix);
	else
		printI(IPV4FMT, name, address->af, address->addr, address->port, postfix);
}

static void dump_proxy_info(const char *prefix, struct d_proxy_info *pi)
{
	printI("%sproxy on %s {\n", prefix, names_to_str(&pi->on_hosts));
	++indent;
	dump_address("inside", &pi->inside, ";\n");
	if(pi->public_inside.addr)
		dump_address("public-inside", &pi->public_inside, ";\n");
	dump_address("outside", &pi->outside, ";\n");
	if(pi->public_outside.addr)
		dump_address("public-outside", &pi->public_outside, ";\n");
	dump_options2("options", &pi->options, dump_proxy_plugins, &pi->plugins);
	--indent;
	printI("}\n");
}

static void dump_volume(int has_lower, struct d_volume *vol)
{
	if (!vol->implicit) {
		printI("volume %d {\n", vol->vnr);
		++indent;
	}

	/* Handle volume of '_remote_host' */
	if (!vol->device && !vol->disk && !vol->meta_disk && !vol->meta_index)
		goto out;

	dump_options2("disk", &vol->disk_options,
		      dump_peer_device_options, &vol->pd_options);

	if (vol->parsed_device || verbose) {
		printI("device%*s", -19 + INDENT_WIDTH * indent, "");
		if (vol->device)
			printf("%s ", esc(vol->device));
		printf("minor %d;\n", vol->device_minor);
	}

	if (!has_lower && (vol->parsed_disk || verbose))
		printA("disk", esc(vol->disk ? vol->disk : "none"));

	if (!has_lower && (vol->parsed_meta_disk || verbose) && vol->disk) {
		if (!strcmp(vol->meta_index, "flexible")) {
			if (strcmp(vol->platform, "windows") == 0)
				printI(MDISK, "meta-disk", vol->meta_disk);
			else
				printI(MDISK, "meta-disk", esc(vol->meta_disk));
		}
		else if (!strcmp(vol->meta_index, "internal"))
			printA("meta-disk", "internal");
		else {
			if (strcmp(vol->platform, "windows") == 0)
				printI(MDISKI, "meta-disk", vol->meta_disk, vol->meta_index);
			else
				printI(MDISKI, "meta-disk", esc(vol->meta_disk), vol->meta_index);
		}
	}

	if (!vol->implicit) {
	out:
		--indent;
		printI("}\n");
	}
}

static void dump_host_info(struct d_host_info *hi)
{
	struct d_volume *vol;

	if (!hi) {
		printI("  # No host section data available.\n");
		return;
	}

	if (hi->implicit && !verbose)
		return;

	if (hi->lower) {
		printI("stacked-on-top-of %s {\n", esc(hi->lower->name));
		++indent;
		printI("# on %s \n", names_to_str(&hi->on_hosts));
	} else if (hi->by_address) {
#ifdef CONFIG_MULTI_PLATFORM
		if (hi->platform != NULL) {
			if (strcmp(hi->platform, "windows") == 0)
				dump_address("floating-on-windows", &hi->address, " {\n");
			else if (strcmp(hi->platform, "linux") == 0)
				dump_address("floating-on-linux", &hi->address, " {\n");
			else
				dump_address("floating", &hi->address, " {\n");
		} else
			dump_address("floating", &hi->address, " {\n");
#else
		dump_address("floating", &hi->address, " {\n");
#endif
		++indent;
	} else {
#ifdef CONFIG_MULTI_PLATFORM
		if (hi->platform != NULL) {
			if (strcmp(hi->platform, "windows") == 0)
				printI("on-windows %s {\n", names_to_str(&hi->on_hosts));
			else if (strcmp(hi->platform, "linux") == 0)
				printI("on-linux %s {\n", names_to_str(&hi->on_hosts));
			else
				printI("on %s {\n", names_to_str(&hi->on_hosts));
		} else
			printI("on %s {\n", names_to_str(&hi->on_hosts));
#else
		printI("on %s {\n", names_to_str(&hi->on_hosts));
#endif
		++indent;
	}
	printI("node-id %s;\n", hi->node_id);
	if(hi->group)
		printI("group %s;\n", hi->group);
	dump_options("options", &hi->node_options);

	for_each_volume(vol, &hi->volumes) {
		if (vol->parsed_device || vol->parsed_disk || vol->parsed_meta_disk || verbose)
			dump_volume(!!hi->lower, vol);
	}

	if (!hi->by_address && hi->address.addr)
		dump_address("address", &hi->address, ";\n");
	if(hi->public_address.addr)
		dump_address("public-address", &hi->public_address, ";\n");
	if (hi->proxy_compat_only && !verbose)
		dump_proxy_info("", hi->proxy_compat_only);
	--indent;
	printI("}\n");
}

static void dump_hname_address_pairs(struct hname_address_pairs *hname_address_pairs)
{
	struct hname_address *ha;

	STAILQ_FOREACH(ha, hname_address_pairs, link) {
		if (ha->by_address || ha->faked_hostname) {
			dump_address("address", &ha->address,
				ssprintf("%s# on %s\n", ha->proxy ? " " : "; ", ha->name));
		} else {
			// output group if the hname_address is from a group, otherwise output host name.
			if (ha->group) {
				printI("group %s", ha->group);
			} else {
				printI("host %s", ha->name);
			}
			if (ha->parsed_address || (verbose && ha->address.addr && !ha->group))
				dump_address(" address", &ha->address, "");
			else if (ha->parsed_port)
				printf(" port %s", ha->address.port);
		}
		
		if (ha->public_address.addr && (!ha->group || ha->parsed_address || ha->parsed_port))
			dump_address(" public-address", &ha->public_address, "");
			
		if (ha->proxy)
			dump_proxy_info(" via ", ha->proxy);
		else
			printf(";\n");
	}
}

static void dump_connection(struct connection *conn)
{
	struct peer_device *pd;
	struct path *path;

	if (conn->implicit && !verbose)
		return;

	printI("connection");
	if (conn->name)
		printf(" %s", esc(conn->name));
	printf(" {\n");
	++indent;

	path = STAILQ_FIRST(&conn->paths);
	if (path->implicit && !verbose) {
		dump_hname_address_pairs(&path->hname_address_pairs);
	} else {
		for_each_path(path, &conn->paths) {
			if (path->group_generated)
				continue;
			printI("path {\n");
			++indent;
			dump_hname_address_pairs(&path->hname_address_pairs);
			--indent;
			printI("}\n");
		}
	}

	dump_options("net", &conn->net_options);
	dump_options("disk", &conn->pd_options);
	STAILQ_FOREACH(pd, &conn->peer_devices, connection_link) {
		if (pd->implicit && !verbose)
			continue;
		printI("volume %d {\n", pd->vnr);
		++indent;
		dump_options("disk", &pd->pd_options);
		--indent;
		printI("}\n");
	}
	--indent;
	printI("}\n");
}

static void __dump_options_xml(struct options *options)
{
	struct d_option *option;

	STAILQ_FOREACH(option, options, link) {
		if (option->value)
			printI("<option name=\"%s\" value=\"%s\"/>\n",
			       option->name,
			       option->is_escaped ? option->value : esc_xml(option->
									    value));
		else
			printI("<option name=\"%s\"/>\n", option->name);
	}
}

static void dump_options_xml2(char *name, struct options *options,
			      void(*within)(struct options *), struct options *ctx)
{
	if (STAILQ_EMPTY(options) && (!ctx || (ctx && STAILQ_EMPTY(ctx))))
		return;

	printI("<section name=\"%s\">\n", name);
	++indent;
	__dump_options_xml(options);
	if (within)
		within(ctx);
	--indent;
	printI("</section>\n");
}

static void dump_peer_device_options_xml(struct options *options)
{
	if (!STAILQ_EMPTY(options))
		__dump_options_xml(options);
}


static void dump_node_options_xml(struct options *options)
{
	if (!STAILQ_EMPTY(options))
		__dump_options_xml(options);
}

static void dump_options_xml(char *name, struct options *options)
{
	dump_options_xml2(name, options, NULL, NULL);
}

static void dump_userdata_entries_xml(struct options *options)
{
	struct d_option *option;

	STAILQ_FOREACH(option, options, link) {
		if (option->children) {
			printI("<section name=\"%s\">\n", esc_xml(option->name));
			++indent;
			dump_userdata_entries_xml(option->children);
			--indent;
			printI("</section>\n");
		} else if (option->value) {
			printI("<option name=\"%s\" value=\"%s\"/>\n",
			       esc_xml(option->name),
			       option->is_escaped ? option->value : esc_xml(option->value));
		} else {
			printI("<option name=\"%s\"/>\n", esc_xml(option->name));
		}
	}
}

static void dump_userdata_xml(char *name, struct options *options)
{
	if (STAILQ_EMPTY(options))
		return;

	printI("<section name=\"%s\">\n", name);
	++indent;
	dump_userdata_entries_xml(options);
	--indent;
	printI("</section>\n");
}

static void dump_proxy_plugins_xml(struct options *options)
{
	dump_options_xml("plugin", options);
}

static void dump_global_info_xml()
{
	if (!global_options.minor_count
	    && !global_options.disable_ip_verification
		&& !global_options.hostname
	    && global_options.dialog_refresh == 1)
		return;
	printI("<global>\n");
	++indent;
	if (global_options.disable_ip_verification)
		printI("<disable-ip-verification/>\n");
	if (global_options.minor_count)
		printI("<minor-count count=\"%i\"/>\n",
		       global_options.minor_count);
	if (global_options.dialog_refresh != 1)
		printI("<dialog-refresh refresh=\"%i\"/>\n",
		global_options.dialog_refresh);
	if (global_options.hostname)
		printI("<hostname alias=\"%s\"/>\n",
		global_options.hostname);
	--indent;
	printI("</global>\n");
}

static void dump_common_info_xml()
{
	if (!common)
		return;
	printI("<common>\n");
	++indent;
	fake_startup_options(common);
	dump_options_xml("options", &common->res_options);
	dump_options_xml2("options", &common->res_options,
			  dump_node_options_xml, &common->node_options);
	dump_options_xml("net", &common->net_options);
	dump_options_xml2("disk", &common->disk_options,
			  dump_peer_device_options_xml, &common->pd_options);
	dump_options_xml("startup", &common->startup_options);
	dump_options_xml2("proxy", &common->proxy_options,
			  dump_proxy_plugins, &common->proxy_plugins);
	dump_options_xml("handlers", &common->handlers);
	dump_userdata_xml("userdata", &common->userdata);
	--indent;
	printI("</common>\n");
}

static void dump_proxy_info_xml(struct d_proxy_info *pi)
{
	printI("<proxy hostname=\"%s\">\n", names_to_str(&pi->on_hosts));
	++indent;
	printI("<inside family=\"%s\" port=\"%s\">%s</inside>\n", pi->inside.af,
	       pi->inside.port, pi->inside.addr);
	if(pi->public_inside.addr)
		printI("<public-inside family=\"%s\" port=\"%s\">%s</public-inside>\n",
		       pi->public_inside.af, pi->public_inside.port, pi->public_inside.addr);
	printI("<outside family=\"%s\" port=\"%s\">%s</outside>\n",
	       pi->outside.af, pi->outside.port, pi->outside.addr);
	if(pi->public_outside.addr)
		printI("<public-outside family=\"%s\" port=\"%s\">%s</public-outside>\n",
		       pi->public_outside.af, pi->public_outside.port, pi->public_outside.addr);
	dump_options_xml2("options", &pi->options, dump_proxy_plugins_xml, &pi->plugins);
	--indent;
	printI("</proxy>\n");
}

static void dump_volume_xml(struct d_volume *vol)
{
	printI("<volume vnr=\"%d\">\n", vol->vnr);
	++indent;

	dump_options_xml2("disk", &vol->disk_options,
			  dump_peer_device_options_xml, &vol->pd_options);
	printI("<device minor=\"%d\">%s</device>\n", vol->device_minor,
	       esc_xml(vol->device));
	printI("<disk>%s</disk>\n", esc_xml(vol->disk));

	if (vol->meta_index) {
		/* Stacked do not have this... */
		if (!strcmp(vol->meta_index, "flexible")) {
			if (strcmp(vol->platform, "windows") == 0)
				printI("<meta-disk>%s</meta-disk>\n", vol->meta_disk);
			else
				printI("<meta-disk>%s</meta-disk>\n", esc_xml(vol->meta_disk));
		} else if (!strcmp(vol->meta_index, "internal"))
			printI("<meta-disk>internal</meta-disk>\n");
		else {
			if (strcmp(vol->platform, "windows") == 0)
				printI("<meta-disk index=\"%s\">%s</meta-disk>\n", vol->meta_index, vol->meta_disk);
			else
				printI("<meta-disk index=\"%s\">%s</meta-disk>\n", vol->meta_index, esc_xml(vol->meta_disk));
		}
	}
	--indent;
	printI("</volume>\n");
}

static void dump_host_info_xml(struct d_host_info *hi)
{
	struct d_volume *vol;

	if (!hi) {
		printI("<!-- No host section data available. -->\n");
		return;
	}

	if (hi->by_address) {
#ifdef CONFIG_MULTI_PLATFORM
		if (hi->platform)
			printI("<host floating=\"1\" platform=\"%s\">\n", hi->platform);
		else
			printI("<host floating=\"1\">\n");
#else
		printI("<host floating=\"1\">\n");
#endif
	}
	else {
#ifdef CONFIG_MULTI_PLATFORM
		if (hi->platform)
			printI("<host name=\"%s\" platform=\"%s\">\n", names_to_str(&hi->on_hosts), hi->platform);
		else
			printI("<host name=\"%s\">\n", names_to_str(&hi->on_hosts));
#else	
		printI("<host name=\"%s\">\n", names_to_str(&hi->on_hosts));
#endif
	}

	++indent;
	if(hi->group)
		printI("<group>%s</group>\n", hi->group);
	dump_options_xml("options", &hi->node_options);
	for_each_volume(vol, &hi->volumes)
		dump_volume_xml(vol);

	printI("<address family=\"%s\" port=\"%s\">%s</address>\n",
	       hi->address.af, hi->address.port, hi->address.addr);
	if(hi->public_address.addr)
		printI("<public-address family=\"%s\" port=\"%s\">%s</public-address>\n",
			hi->public_address.af, hi->public_address.port, hi->public_address.addr);
	--indent;
	printI("</host>\n");
}

static void dump_hname_address_pairs_xml(struct hname_address_pairs *hname_address_pairs)
{
	struct hname_address *ha;

	STAILQ_FOREACH(ha, hname_address_pairs, link) {
		// output group if the hname_address is from a group, otherwise output host name.
		if (ha->group) {
			printI("<group name=\"%s\">", ha->group);
		} else {
			printI("<host name=\"%s\">", ha->name);
		}
		if (ha->proxy) {
			printf("\n");
			++indent;
			printI("");
		}
		if (ha->address.addr)
			printf("<address family=\"%s\" port=\"%s\">%s</address>",
			       ha->address.af, ha->address.port, ha->address.addr);
		else
			printf("<address family=\"%s\" port=\"%s\">%s</address>",
			       ha->host_info->address.af, ha->host_info->address.port,
			       ha->host_info->address.addr);

		if(ha->public_address.addr)
			printf("<public-address family=\"%s\" port=\"%s\">%s</public-address>",
			       ha->public_address.af, ha->public_address.port,
			       ha->public_address.addr);

		if (ha->proxy) {
			printf("\n");
			dump_proxy_info_xml(ha->proxy);
			--indent;
			if (ha->group) {
				printI("</group>\n");
			} else {
				printI("</host>\n");
			}
		} else {
			if (ha->group) {
				printf("</group>\n");
			} else {
				printf("</host>\n");
			}
		}
	}
}

static void dump_connection_xml(struct connection *conn)
{
	struct peer_device *pd;
	struct path *path;


	if (conn->name)
		printI("<connection name=\"%s\">\n", esc_xml(conn->name));
	else
		printI("<connection>\n");
	++indent;

	path = STAILQ_FIRST(&conn->paths);
	if (path->implicit && !verbose) {
		dump_hname_address_pairs_xml(&path->hname_address_pairs);
	} else {
		for_each_path(path, &conn->paths) {
			if (path->group_generated)
				continue;
			printI("<path>\n");
			++indent;
			dump_hname_address_pairs_xml(&path->hname_address_pairs);
			--indent;
			printI("</path>\n");
		}
	}

	dump_options_xml("net", &conn->net_options);
	dump_options_xml("disk", &conn->pd_options);
	STAILQ_FOREACH(pd, &conn->peer_devices, connection_link) {
		if (pd->implicit && !verbose)
			continue;
		printI("<volume vnr=\"%d\">\n", pd->vnr);
		++indent;
		dump_options_xml("disk", &pd->pd_options);
		--indent;
		printI("</volume>\n");
	}
	--indent;
	printI("</connection>\n");
}

static void fake_startup_options(struct d_resource *res)
{
	struct d_option *opt;

	if (res->stacked_timeouts) {
		opt = new_opt(strdup("stacked-timeouts"), NULL);
		insert_tail(&res->startup_options, opt);
	}
}

static void dump_mesh(struct d_resource *res)
{
	struct mesh *mesh;

	STAILQ_FOREACH(mesh, &res->meshes, link) {
		struct d_name *h, *g;
		struct d_host_info *host;
		bool found_group;
		bool first_host = false;

		printI("connection-mesh {\n");
		++indent;
		if(!STAILQ_EMPTY(&mesh->groups)) {
			printI("groups");
			STAILQ_FOREACH(g, &mesh->groups, link)
				printf(" %s", g->name);
			printf(";\n");
		}
		if(!STAILQ_EMPTY(&mesh->hosts)) {
			STAILQ_FOREACH(h, &mesh->hosts, link) {
				found_group = false;
				host = find_host_info_by_name(res, h->name);
				if(host && host->group) {
					STAILQ_FOREACH(g, &mesh->groups, link) {
						if(!strcmp(host->group, g->name)) {
							found_group = true;
							break;
						}
					}
				}
				if(!found_group) {
					if(!first_host) {
						printI("hosts");
						first_host = true;
					}
					printf(" %s", h->name);
				}
			}
			// fix wrong semicolon output
			if(first_host)
				printf(";\n");
		}
		dump_options("net", &mesh->net_options);
		--indent;
		printI("}\n");
	}
}

int adm_dump(const struct cfg_ctx *ctx)
{
	struct d_host_info *host;
	struct d_resource *res = ctx->res;
	struct connection *conn;
	struct d_volume *vol;

	if (!res) {
		printI("# no resources configured\n");
		return 0;
	}

	printI("# resource %s on %s: %s, %s\n",
	       esc(res->name), hostname,
	       res->ignore ? "ignored" : "not ignored",
	       res->stacked ? "stacked" : "not stacked");
	printI("# defined at %s:%u\n", res->config_file, res->start_line);
	printI("resource %s {\n", esc(res->name));
	++indent;

	if (res->template)
		printI("template-file %s;\n", esc(res->template->config_file));

	for_each_volume(vol, &res->volumes) {
		if (!verbose && (vol->parsed_device || vol->parsed_disk || vol->parsed_meta_disk))
			dump_volume(res->stacked, vol);
	}

	for_each_host(host, &res->all_hosts)
		dump_host_info(host);

	for_each_connection(conn, &res->connections)
		dump_connection(conn);

	if (!verbose)
		dump_mesh(res);

	fake_startup_options(res);
	dump_options2("options", &res->res_options,
			dump_node_options, &res->node_options);
	dump_options("net", &res->net_options);
	dump_options2("disk", &res->disk_options,
		      dump_peer_device_options, &res->pd_options);
	dump_options("startup", &res->startup_options);
	dump_options2("proxy", &res->proxy_options,
			dump_proxy_plugins, &res->proxy_plugins);
	dump_options("handlers", &res->handlers);
	dump_userdata("userdata", &res->userdata);
	--indent;
	printf("}\n\n");

	return 0;
}

int adm_dump_xml(const struct cfg_ctx *ctx)
{
	struct d_host_info *host;
	struct d_resource *res = ctx->res;
	struct connection *conn;

	if (!res) {
		printI("<!-- No resources configured -->\n");
		return 0;
	}

	printI("<resource name=\"%s\" conf-file-line=\"%s:%u\">\n",
		esc_xml(res->name),
		esc_xml(res->config_file), res->start_line);
	++indent;

	if (res->template)
		printI("<template file=\"%s\">\n", esc_xml(res->template->config_file));

	// else if (common && common->protocol) printA("# common protocol", common->protocol);
	for_each_host(host, &res->all_hosts)
		dump_host_info_xml(host);
	for_each_connection(conn, &res->connections)
		dump_connection_xml(conn);
	fake_startup_options(res);
	dump_options_xml2("options", &res->res_options,
			dump_node_options_xml, &res->node_options);
	dump_options_xml("net", &res->net_options);
	dump_options_xml2("disk", &res->disk_options,
			  dump_peer_device_options_xml, &res->pd_options);
	dump_options_xml("startup", &res->startup_options);
	dump_options_xml2("proxy", &res->proxy_options,
			dump_proxy_plugins_xml, &res->proxy_plugins);
	dump_options_xml("handlers", &res->handlers);
	dump_userdata_xml("userdata", &res->userdata);
	--indent;
	printI("</resource>\n");

	return 0;
}

void print_dump_xml_header(void)
{
	printf("<config file=\"%s\">\n", parse_file);
	++indent;
	dump_global_info_xml();
	dump_common_info_xml();
}

void print_dump_header(void)
{
	printf("# %s\n", parse_file);
	dump_global_info();
	dump_common_info();
}
