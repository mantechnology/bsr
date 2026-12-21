#include <net/sock.h>

void foo(struct net *net)
{
	(void)&sock_inuse_add;
	sock_inuse_add(net, 1);
}
