#include <linux/fs.h>

struct renamedata *foo(struct renamedata *rd)
{
	rd->mnt_idmap = (struct mnt_idmap *)NULL;
	return rd;
}
