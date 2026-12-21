#include <linux/timer.h>

int foo(struct timer_list *timer)
{
	(void)&timer_delete_sync;
	return timer_delete_sync(timer);
}
