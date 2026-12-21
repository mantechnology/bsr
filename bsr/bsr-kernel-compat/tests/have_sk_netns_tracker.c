#include <net/net_namespace.h>
#include <net/sock.h>

void foo(struct sock *sk)
{
	(void)&get_net_track;
	get_net_track(sock_net(sk), &sk->ns_tracker, GFP_KERNEL);
}
