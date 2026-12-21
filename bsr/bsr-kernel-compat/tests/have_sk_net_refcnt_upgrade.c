#include <net/sock.h>

void foo(struct sock *sk)
{
	(void)&sk_net_refcnt_upgrade;
	sk_net_refcnt_upgrade(sk);
}
