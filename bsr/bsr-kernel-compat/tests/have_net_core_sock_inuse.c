#include <linux/percpu.h>
#include <net/net_namespace.h>

#ifndef CONFIG_PROC_FS
#error "legacy socket inuse accounting is disabled"
#endif

void foo(struct net *net)
{
	this_cpu_add(*net->core.sock_inuse, 1);
}
