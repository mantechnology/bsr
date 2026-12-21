#include <linux/fs.h>
#include <linux/blkdev.h>

#ifdef CONFIG_SYSFS
void dummy(struct block_device *bdev, struct gendisk *disk)
{
	int (*link_holder)(struct block_device *, struct gendisk *) =
		bd_link_disk_holder;
	void (*unlink_holder)(struct block_device *, struct gendisk *) =
		bd_unlink_disk_holder;

	if (!link_holder(bdev, disk))
		unlink_holder(bdev, disk);
}
#endif
