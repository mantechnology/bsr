#include <linux/fs.h>

struct renamedata *foo(struct renamedata *rd)
{
	rd->old_parent = (struct dentry *)NULL;
	rd->new_parent = (struct dentry *)NULL;
	return rd;
}
