#include <linux/fs.h>

#ifndef __same_type
# define __same_type(a, b) __builtin_types_compatible_p(typeof(a), typeof(b))
#endif

void dummy(void)
{
	struct renamedata rd;
	struct delegated_inode *delegated = NULL;

	BUILD_BUG_ON(!(__same_type(rd.delegated_inode, delegated)));
}
