#include <linux/fs.h>

#ifndef __same_type
# define __same_type(a, b) __builtin_types_compatible_p(typeof(a), typeof(b))
#endif

struct mnt_idmap;
struct delegated_inode;

void dummy(void)
{
	struct dentry *(*mkdir4)(struct mnt_idmap *, struct inode *,
				 struct dentry *, umode_t) = NULL;
	struct dentry *(*mkdir5)(struct mnt_idmap *, struct inode *,
				 struct dentry *, umode_t,
				 struct delegated_inode *) = NULL;

	BUILD_BUG_ON(!__same_type(&vfs_mkdir, mkdir4) &&
		     !__same_type(&vfs_mkdir, mkdir5));
}
