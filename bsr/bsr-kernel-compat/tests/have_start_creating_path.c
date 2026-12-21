#include <linux/fs.h>
#include <linux/namei.h>

void foo(void)
{
	struct path path;
	struct dentry *dentry;

	(void)&start_creating_path;
	(void)&end_creating_path;
	dentry = start_creating_path(AT_FDCWD, "", &path, LOOKUP_DIRECTORY);
	end_creating_path(&path, dentry);
}
