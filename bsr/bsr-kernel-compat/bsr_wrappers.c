#include "../../bsr/bsr_int.h"
#include "bsr_wrappers.h"

#ifdef _WIN
void bio_set_op_attrs(struct bio *bio, const int op, const long flags)
{
	/* If we explicitly issue discards or write_same, we use
	* blkdev_isse_discard() and blkdev_issue_write_same() helpers.
	* If we implicitly submit them, we just pass on a cloned bio to
	* generic_make_request().  We expect to use bio_set_op_attrs() with
	* REQ_OP_READ or REQ_OP_WRITE only. */
	BUG_ON(!(op == REQ_OP_READ || op == REQ_OP_WRITE));
	bio->bi_rw |= (op | flags);
}
#endif

#ifdef _LIN
#include <net/net_namespace.h>
#include <net/sock.h>

/* Call before publishing a newly created kernel TCP socket.  The TCP sock,
 * including its close timers, must own the netns reference until destruction.
 */
void bsr_sk_net_refcnt_upgrade(struct sock *sk)
{
#ifdef COMPAT_HAVE_SK_NET_REFCNT
#if !defined(COMPAT_HAVE_SK_NET_REFCNT_UPGRADE) || !defined(SK_NET_REFCNT_UPGRADE_EXPORTED)
	struct net *net = sock_net(sk);
#endif

	if (sk->sk_net_refcnt)
		return;

#if defined(COMPAT_HAVE_SK_NET_REFCNT_UPGRADE) && defined(SK_NET_REFCNT_UPGRADE_EXPORTED)
	sk_net_refcnt_upgrade(sk);
#else
#if defined(COMPAT_HAVE_NETNS_TRACKER_FREE) && !defined(COMPAT_HAVE_SK_NETNS_TRACKER)
#error "socket netns tracker conversion requires get_net_track"
#endif
#ifdef COMPAT_HAVE_NETNS_TRACKER_FREE
	__netns_tracker_free(net, &sk->ns_tracker, false);
#endif
/* EL 10.3 declares net_passive_dec() for in-kernel users only. */
#if defined(COMPAT_HAVE_NET_PASSIVE_DEC) && defined(NET_PASSIVE_DEC_EXPORTED)
	net_passive_dec(net);
#endif
	sk->sk_net_refcnt = 1;
#ifdef COMPAT_HAVE_SK_NETNS_TRACKER
	get_net_track(net, &sk->ns_tracker, GFP_KERNEL);
#else
	get_net(net);
#endif
#ifdef COMPAT_HAVE_SOCK_INUSE_ADD
	sock_inuse_add(net, 1);
#elif defined(CONFIG_PROC_FS) && defined(COMPAT_HAVE_NET_CORE_SOCK_INUSE)
	/* Older kernels keep sock_inuse_add() private to net/core/sock.c. */
	this_cpu_add(*net->core.sock_inuse, 1);
#endif
#endif
#else
	/* Older kernels already give every socket a netns reference. */
	(void)sk;
#endif
}

#ifndef COMPAT_HAVE_PROC_CREATE_SINGLE
#include <linux/proc_fs.h>
/* This compat wrapper is not generic, only good enough for bsr */
extern int bsr_seq_show(struct seq_file *seq, void *v);

static int bsr_proc_single_open(struct inode *inode, struct file *file)
{
    return single_open(file, bsr_seq_show, NULL);
}

struct proc_dir_entry *proc_create_single(const char *name, umode_t mode,
        struct proc_dir_entry *parent,
        int (*show)(struct seq_file *, void *))
{
    static const struct file_operations bsr_proc_single_fops = {
        .open           = bsr_proc_single_open,
        .read           = seq_read,
        .llseek         = seq_lseek,
        .release        = single_release,
    };

    return proc_create_data(name, mode, parent, &bsr_proc_single_fops, NULL);
}
#endif
#endif