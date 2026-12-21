#include <linux/timer.h>

int foo(struct timer_list *timer)
{
	(void)&timer_delete;
	return timer_delete(timer);
}
