#include <linux/fs.h>
#include <linux/namei.h>

void foo(void)
{
	struct qstr name = QSTR_INIT("", 0);

	(void)&lookup_one;
	lookup_one(&nop_mnt_idmap, &name, (struct dentry *)NULL);
}
