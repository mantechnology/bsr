#include <net/sock.h>

int foo(struct sock *sk)
{
	return sk->sk_net_refcnt;
}
