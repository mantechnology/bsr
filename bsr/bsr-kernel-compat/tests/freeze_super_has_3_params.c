#include <linux/fs.h>

/* a usable freeze API must also provide matching thaw semantics. */
void dummy(void)
{
	struct super_block *sb = NULL;

	freeze_super(sb, FREEZE_HOLDER_KERNEL, NULL);
	thaw_super(sb, FREEZE_HOLDER_KERNEL, NULL);
}
