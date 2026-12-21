#include <net/net_namespace.h>
#include <net/sock.h>

void foo(struct sock *sk)
{
	(void)&__netns_tracker_free;
	__netns_tracker_free(sock_net(sk), &sk->ns_tracker, false);
}
