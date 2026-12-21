#include "../../../bsr/bsr_int.h"
#ifdef _LIN_FAST_SYNC
#include <linux/fs.h>
#include <linux/buffer_head.h>
#include "ext_fs.h"
#include "xfs_fs.h"
#include "btrfs_fs.h"

static inline bool bsr_verify_in_progress(struct bsr_device *device)
{
	struct bsr_peer_device *peer_device;
	for_each_peer_device(peer_device, device) {
		if (peer_device->repl_state[NOW] == L_VERIFY_S)
			return true;
	}
	return false;
}

static bool read_ext_and_xfs_superblock(struct file *fd, char *super_block, int size)
{
	ssize_t ret;

	if(super_block == NULL)
		return false;
	/* read 2048 bytes.
	 *   ext superblock is starting at the 1024 bytes, size is 1024 bytes
	 *   xfs superblock is starting at the 0 byte, size is 512 bytes	
	*/

	ret = bsr_read(fd, super_block, size, &fd->f_pos);
	
	if (ret < 0 || ret != size) {
		bsr_err(91, BSR_LC_BITMAP, NO_OBJECT, "Failed to read super block. err(%ld)", ret);
		return false;
	}
	return true;
}

static void try_update_superblock(struct bsr_device *device, struct file *fd, struct btrfs_super_block *btrfs_sb, struct btrfs_super_block *tmp_sb, u64 offset, const char *label) {
    if (BTRFS_SUPER_BLOCK_SIZE == bsr_read_data(fd, tmp_sb, BTRFS_SUPER_BLOCK_SIZE, offset)) {
        if (is_btrfs_fs(tmp_sb)) {
            u64 gen = le64_to_cpu(tmp_sb->generation);
            bsr_info(131, BSR_LC_BITMAP, device, "BTRFS %s super block generation : %llu", label, gen);
            if (le64_to_cpu(btrfs_sb->generation) < gen) {
                memcpy(btrfs_sb, tmp_sb, BTRFS_SUPER_BLOCK_SIZE);
            }
        }
    }
}

#include <linux/kmod.h>
#include <linux/namei.h>

PVOID GetVolumeBitmap(struct bsr_device *device, ULONGLONG * ptotal_block, ULONG * pbytes_per_block)
{
	struct file *fd;
	PVOLUME_BITMAP_BUFFER bitmap_buf = NULL;
	char * super_block = NULL;
	char disk_name[512] = {0};
	bool freezed = false;
	struct super_block *sb = NULL;
	struct path p;

#ifdef COMPAT_HAVE_SET_FS
	mm_segment_t old_fs = get_fs();
#endif
	struct block_device *bdev = NULL;
	
	sprintf(disk_name, "/dev/bsr%d", device->minor);
#ifdef COMPAT_HAVE_SET_FS
	set_fs(KERNEL_DS);
#endif

	fd = filp_open(disk_name, O_RDONLY, 0);
	if (fd == NULL || IS_ERR(fd)) {
		bsr_err(71, BSR_LC_VOLUME, device, "Failed to get volume bitmap due to failure to open %s", disk_name);
		goto out;
	}

#if defined(COMPAT_HAVE_HD_STRUCT)
	bdev = bdget_disk(device->vdisk, 0);
#elif defined(COMPAT_HAVE_BDGRAB)
	bdev = bdgrab(device->vdisk->part0);
#else // kernel >= v5.14
	bdev = device->vdisk->part0;
#endif
	if (bdev == NULL)
		goto out;
	
#ifdef COMPAT_HAVE_BD_SUPER
	if(bdev->bd_super) {
		// journal log flush
#ifdef COMPAT_FREEZE_BDEV_RETURNS_INT
        if(freeze_bdev(bdev)) {
			bsr_warn(103, BSR_LC_VOLUME, device, "Failed to freeze bdev %s", disk_name);
			goto close;
		}
#else
		if(IS_ERR(freeze_bdev(bdev))) {
			bsr_warn(104, BSR_LC_VOLUME, device, "Failed to freeze bdev %s", disk_name);
			goto close;
		}
#endif
		freezed = true;
		// meta flush
		if(fsync_bdev(bdev)) {
			bsr_warn(105, BSR_LC_VOLUME, device, "Failed to fsync bdev %s", disk_name);
			goto close;
		}
		invalidate_bdev(bdev);
	} 
#endif

	// obtain the device's mount pointer path and get a super block. If it's mounted but doesn't get the mount pointer path, it works as a full sync.
	if(!freezed) {
		int len = snprintf(NULL, 0, "bsradm minor-mount-path minor-%d", device->minor);
		char *cmd = bsr_kmalloc(len + 1, GFP_KERNEL, '');
		char *argv[4];
		int ret; 
		
		static char *envp[] = {
			"HOME=/",
			"PATH=/sbin:/usr/sbin:/bin:/usr/bin",
			NULL
		};

		bsr_info(106, BSR_LC_VOLUME, device, "bdev for super block is not supported, checking mount information. %s", disk_name);
		snprintf(cmd, len + 1, "bsradm minor-mount-path minor-%d", device->minor);

		argv[0] = "/bin/sh";
		argv[1] = "-c";
		argv[2] = cmd;
		argv[3] = NULL;

		ret = call_usermodehelper(argv[0], argv, envp, UMH_WAIT_PROC);
		kfree(cmd);
		if (!ret) {
			mutex_lock(&device->resource->adm_mutex);
			if(device->mount_path != NULL) {
				if(device->mount_path[0] != '\0') {
					bsr_info(102, BSR_LC_VOLUME, device, "minor %d, mount path : %s", device->minor, device->mount_path);
					ret = kern_path(device->mount_path, LOOKUP_FOLLOW, &p);
					if (!ret) {
						sb = p.dentry->d_inode->i_sb;
#ifdef COMPAT_HAVE_FREEZE_SUPER
						if(freeze_super(sb)) 
#elif defined(COMPAT_FREEZE_SUPER_HAS_2_PARAMS)
						if(freeze_super(sb, FREEZE_HOLDER_KERNEL)) 
#elif defined(COMPAT_FREEZE_SUPER_HAS_3_PARAMS)
						if(freeze_super(sb, FREEZE_HOLDER_KERNEL, NULL))
#else
						bsr_warn(111, BSR_LC_VOLUME, device, "Freeze failed because the filesystem is mounted but does not support superblock freeze. %s", disk_name);
						kfree(device->mount_path);
						device->mount_path = NULL;
						mutex_unlock(&device->resource->adm_mutex);
						path_put(&p);
						goto close;
#endif
						{
							bsr_warn(106, BSR_LC_VOLUME, device, "Failed to freeze_super %s", disk_name);
							kfree(device->mount_path);
							device->mount_path = NULL;
							mutex_unlock(&device->resource->adm_mutex);
							path_put(&p);
							goto close;
						}
						invalidate_bdev(bdev);
						freezed = true;
					} else {
						bsr_warn(107, BSR_LC_VOLUME, device, "Failed to get superblock from mount path %s", device->mount_path);
						kfree(device->mount_path);
						device->mount_path = NULL;
						mutex_unlock(&device->resource->adm_mutex);
						goto close;
					} 
				} else {
					bsr_info(110, BSR_LC_VOLUME, device, "minor %d is not mounted.", device->minor);
					// if the filesystem is not mounted, it should operate with a full sync; exceptionally,
					//			if the file system check has already completed during the initial promotion, it should operate with a fast sync.
					// if the filesystem is not mounted and verify is not in progress, it should operate with a full sync.
					if(!test_bit(UUID_WERE_INITIAL_BEFORE_PROMOTION, &device->flags) && !bsr_verify_in_progress(device)) {
						kfree(device->mount_path);
						device->mount_path = NULL;
						mutex_unlock(&device->resource->adm_mutex);
						goto close;
					}
				}
				kfree(device->mount_path);
				device->mount_path = NULL;
			} else {
				bsr_warn(109, BSR_LC_VOLUME, device, "FIXME: Unexpected situation, mount path is set to NULL.");
				mutex_unlock(&device->resource->adm_mutex);
				goto close;
			}
			mutex_unlock(&device->resource->adm_mutex);
		} else {
			bsr_warn(108, BSR_LC_VOLUME, device, "Failed to execute command for getting mount path. ret=%d", ret);
			goto close;
		}
	}
	
	// allocate as the superblock size of btrfs with the largest superblock size among ext, xfs, and btrfs supported.
	super_block = bsr_kmalloc(BTRFS_SUPER_BLOCK_SIZE, GFP_ATOMIC|__GFP_NOWARN, '');
	if(!read_ext_and_xfs_superblock(fd, super_block, BTRFS_SUPER_BLOCK_SIZE)) {
		if(super_block) {
			bsr_kfree(super_block);
			super_block = NULL;
		}
		goto close;
	}

	if (is_ext_fs((struct ext_super_block *)(super_block + EXT_SUPER_BLOCK_OFFSET))) {
		// for ext-filesystem
		struct ext_super_block *ext_sb = (struct ext_super_block *)(super_block + EXT_SUPER_BLOCK_OFFSET);

		*ptotal_block = ALIGN(ext_blocks_count(ext_sb), BITS_PER_BYTE);
		*pbytes_per_block = EXT_BLOCK_SIZE(ext_sb);

		bitmap_buf = read_ext_bitmap(fd, ext_sb);
	}
	else if (is_xfs_fs((struct xfs_sb *)super_block)){
		// for xfs filesystem
		struct xfs_sb *xfs_sb = (struct xfs_sb *)super_block;

		*ptotal_block = ALIGN(be64_to_cpu(xfs_sb->sb_dblocks), BITS_PER_BYTE);
		*pbytes_per_block = be32_to_cpu(xfs_sb->sb_blocksize);
		
		bitmap_buf = read_xfs_bitmap(fd, xfs_sb);
	} else {
		struct btrfs_super_block *btrfs_sb = NULL;
		
		btrfs_sb = bsr_kmalloc(BTRFS_SUPER_BLOCK_SIZE, GFP_ATOMIC|__GFP_NOWARN, '');
		if(!btrfs_sb) {
			bsr_kfree(super_block);
			super_block = NULL;
			goto close;
		}

		// get the latest superblock among superblocks
		memset(super_block, 0, BTRFS_SUPER_BLOCK_SIZE);
		memset(btrfs_sb, 0, BTRFS_SUPER_BLOCK_SIZE);
		try_update_superblock(device, fd, btrfs_sb, (struct btrfs_super_block *)super_block, BTRFS_SUPER_BLOCK_OFFSET, "primary");
		try_update_superblock(device, fd, btrfs_sb, (struct btrfs_super_block *)super_block, BTRFS_FIRST_COPY_SUPER_BLOCK_OFFSET, "first");
		try_update_superblock(device, fd, btrfs_sb, (struct btrfs_super_block *)super_block, BTRFS_SECOND_COPY_SUPER_BLOCK_OFFSET, "secondary");

		if(is_btrfs_fs(btrfs_sb)) {
			struct btrfs_dev_item *dev_item = &btrfs_sb->dev_item; 

			*ptotal_block = ALIGN((le64_to_cpu(dev_item->total_bytes) >> BM_BLOCK_SHIFT), BITS_PER_BYTE);
			*pbytes_per_block = 1 << BM_BLOCK_SHIFT;
			bitmap_buf = read_btrfs_bitmap(fd, btrfs_sb);
		} else 
			bsr_warn(174, BSR_LC_RESYNC_OV, device, "Disk (%s) is a file system that does not support fast sync. fast sync supports ext, xfs, btrfs.", disk_name);
		
		if(btrfs_sb) {
			bsr_kfree(btrfs_sb);
			btrfs_sb = NULL;
		} 
	}

	if(super_block) {
		bsr_kfree(super_block);
		super_block = NULL;
	}

close:
	filp_close(fd, NULL);
#ifdef COMPAT_HAVE_SET_FS
	set_fs(old_fs);
#endif
	if(freezed) {
#ifdef COMPAT_HAVE_BD_SUPER
		if(bdev->bd_super)
			thaw_bdev(bdev, bdev->bd_super);
#ifdef COMPAT_HAVE_FREEZE_SUPER
		else if(sb) {
			thaw_super(sb);
			path_put(&p);
		}
#elif defined(COMPAT_FREEZE_SUPER_HAS_2_PARAMS)
		else if(sb) {
			thaw_super(sb, FREEZE_HOLDER_KERNEL);
			path_put(&p);
		}
#elif defined(COMPAT_FREEZE_SUPER_HAS_3_PARAMS)
		else if(sb) {
			thaw_super(sb, FREEZE_HOLDER_KERNEL, NULL);
			path_put(&p);
		}
#endif
#else 
#ifdef COMPAT_HAVE_FREEZE_SUPER
		thaw_super(sb);
		path_put(&p);
#elif defined(COMPAT_FREEZE_SUPER_HAS_2_PARAMS)
		thaw_super(sb, FREEZE_HOLDER_KERNEL);
		path_put(&p);
#elif defined(COMPAT_FREEZE_SUPER_HAS_3_PARAMS)
		thaw_super(sb, FREEZE_HOLDER_KERNEL, NULL);
		path_put(&p);
#endif
#endif
	}

#if defined(COMPAT_HAVE_BDGRAB) || defined(COMPAT_HAVE_HD_STRUCT)
	if (bdev)
		bdput(bdev);
#endif

out:
	if (bitmap_buf)
		return (PVOLUME_BITMAP_BUFFER)bitmap_buf;
	else 
		return NULL;
}
#else
PVOID GetVolumeBitmap(struct bsr_device *device, ULONGLONG * ptotal_block, ULONG * pbytes_per_block)
{
	return NULL;
}
#endif

int detect_btrfs_raid(struct bsr_device *device, const char *bdev_path)
{
    struct file *filp;
    void *buf = NULL;
    ssize_t ret = 0;
    mm_segment_t oldfs;

    if (!bdev_path || bdev_path[0] != '/')
        return -EINVAL;

    buf = kmalloc(BTRFS_SUPER_BLOCK_SIZE, GFP_KERNEL);
    if (!buf)
        return -ENOMEM;

    filp = filp_open(bdev_path, O_RDONLY | O_LARGEFILE, 0);
    if (IS_ERR(filp)) {
        ret = PTR_ERR(filp);
        kfree(buf);
        return ret;
    }

    filp->f_pos = BTRFS_SUPER_BLOCK_OFFSET;
    oldfs = get_fs();

#ifdef COMPAT_HAVE_SET_FS
    set_fs(KERNEL_DS);
#endif
    ret = bsr_read(filp, buf, BTRFS_SUPER_BLOCK_SIZE, &filp->f_pos);
    set_fs(oldfs);

    if (ret != BTRFS_SUPER_BLOCK_SIZE) {
		bsr_err(112, BSR_LC_VOLUME, device, "Failed to read Btrfs super block (err=%zd)", ret);
		if (ret >= 0)
        	ret = -EIO;
		goto out_close;
    }

    {
        struct btrfs_super_block *sb = (struct btrfs_super_block *)buf; 
        const u64 raid_any_mask =       
            (BTRFS_BLOCK_GROUP_PROFILE_MASK & ~BTRFS_BLOCK_GROUP_DUP);
		u8 *p, *end;
		u16 ns;
		u32 size;                    
		u64 type, profile;                
        bool any_raid = false;        
        struct btrfs_disk_key *key;
        struct btrfs_chunk *chunk;
        size_t chunk_len;

        if (!is_btrfs_fs(sb)) {
			bsr_info(113, BSR_LC_VOLUME, device, "%s is not a btrfs filesystem", bdev_path);
            ret = 0;
            goto out_close;
        }

        size = le32_to_cpu(sb->sys_chunk_array_size);
        if (size > (u32)BTRFS_SYSTEM_CHUNK_ARRAY_SIZE)
            size = (u32)BTRFS_SYSTEM_CHUNK_ARRAY_SIZE;
        if (size == 0) {
			bsr_warn(114, BSR_LC_VOLUME, device, "%s no system chunk entries", bdev_path);
            ret = 0;
            goto out_close;
        }

        p   = sb->sys_chunk_array;
        end = p + size;

        while (p + sizeof(struct btrfs_disk_key) + sizeof(struct btrfs_chunk) <= end) {
            key = (struct btrfs_disk_key *)p;

            if (key->type != BTRFS_CHUNK_ITEM_KEY){
				bsr_warn(115, BSR_LC_VOLUME, device,"non chunk item, stop parsing");             
                break;            
			}

            p += sizeof(struct btrfs_disk_key);
            if (p + sizeof(struct btrfs_chunk) > end) {
				bsr_err(116, BSR_LC_VOLUME, device,"chunk header crosses end");
                ret = -EIO;
                goto out_close;
            }
            chunk = (struct btrfs_chunk *)p;
            ns = le16_to_cpu(chunk->num_stripes);
            chunk_len = sizeof(struct btrfs_chunk)
                      + (ns ? (size_t)(ns - 1) * sizeof(struct btrfs_stripe) : 0);

            if (p + chunk_len > end) {
				bsr_err(117, BSR_LC_VOLUME, device,"chunk body crosses end");	
                ret = -EIO;
                goto out_close;
            }

            type    = le64_to_cpu(chunk->type);
            profile = type & BTRFS_BLOCK_GROUP_PROFILE_MASK;

            if (profile & raid_any_mask) {
				bsr_info(118, BSR_LC_VOLUME, device,"RAID profile detected");
                any_raid = true;
                break;
            }
            p += chunk_len;
        }
        ret = any_raid ? 1 : 0;
    }
out_close:
    filp_close(filp, NULL);
    kfree(buf);
    return ret;
}