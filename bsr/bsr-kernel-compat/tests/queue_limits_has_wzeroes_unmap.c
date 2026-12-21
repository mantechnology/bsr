#include <linux/blkdev.h>

void foo(struct queue_limits *lim)
{
	lim->max_hw_wzeroes_unmap_sectors = 0;
	lim->max_user_wzeroes_unmap_sectors = 0;
	lim->max_wzeroes_unmap_sectors = 0;
}
