#include <linux/net.h>

#ifndef __same_type
# define __same_type(a, b) __builtin_types_compatible_p(typeof(a), typeof(b))
#endif

struct sockaddr_unsized;

void dummy(void)
{
	struct proto_ops ops;
	int (*callback)(struct socket *, struct sockaddr_unsized *, int, int) = NULL;

	BUILD_BUG_ON(!__same_type(ops.connect, callback));
}
