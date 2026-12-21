#include <net/net_namespace.h>

void foo(struct net *net)
{
	(void)&net_passive_dec;
	net_passive_dec(net);
}
