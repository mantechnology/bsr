#include "../../../bsr/bsr_int.h"
#ifdef _LIN_FAST_SYNC
#include "ext_fs.h"
#include <linux/crc32c.h>

inline unsigned long long ext_blocks_count(struct ext_super_block *es)
{
	if(ext_has_feature_64bit(es)) {
		return ((unsigned long long)le32_to_cpu(es->s_blocks_count_hi) << 32) |
			le32_to_cpu(es->s_blocks_count_lo);
	}
	else {
		return le32_to_cpu(es->s_blocks_count_lo);
	}
}

unsigned long long ext_block_bitmap(struct ext_super_block *sb,
			       struct ext_group_desc *bg)
{
	return le32_to_cpu(bg->bg_block_bitmap_lo) |
		(ext_has_feature_64bit(sb) ?
		 (unsigned long long)le32_to_cpu(bg->bg_block_bitmap_hi) << 32 : 0);
}

static __u32 ext_free_blocks_count(struct ext_super_block *sb,
			       struct ext_group_desc *bg)
{
	return le16_to_cpu(bg->bg_free_blocks_count_lo) |
		(ext_has_feature_64bit(sb) ?
		 (__u32)le16_to_cpu(bg->bg_free_blocks_count_hi) << 16 : 0);
}

// for ext-fs debugging
int ext_used_blocks(unsigned int group, char * bitmap,
			unsigned int nbytes, unsigned int offset, unsigned int count)
{
	int used = 0;
	unsigned int i;
	unsigned int j;
	
	offset += group * nbytes;
	for (i = 0; i < count; i++) {
		if (test_bit_le(i, (void *)bitmap)) {
			used++;
			for (j = ++i; j < count && test_bit_le(j, (void *)bitmap); j++)
				used++;
			if (--j != i) {
				i = j;
			}
		}
	}
	
	return used;
}

// for ext-fs debugging
int ext_free_blocks(unsigned int group, char * bitmap,
			unsigned int nbytes, unsigned int offset, unsigned int count)
{
	unsigned int i;
	unsigned int j;
	int free = 0;

	offset += group * nbytes;
	for (i = 0; i < count; i++) {
		if (!test_bit_le(i, (void *)bitmap)) {
			free++;
			for (j = ++i; j < count && !test_bit_le(j, (void *)bitmap); j++)
				free++;
			if (--j != i) {
				i = j;
			}
		}
	}
	
	return free;
}


/* reconstruct only fixed metadata in uninitialized block groups. */
struct ext_bitmap_geometry {
	ULONGLONG total_block;
	unsigned long first_data_block;
	unsigned long blocks_per_group;
	unsigned long group_count;
	unsigned long inode_table_blocks;
	unsigned long gdt_blocks;
};

struct ext_bitmap_failure {
	const char *reason;
	long long group;
};

static bool ext_bitmap_reject(struct ext_bitmap_failure *failure,
		const char *reason, long long group)
{
	failure->reason = reason;
	failure->group = group;
	return false;
}

static bool ext_bitmap_csum_seed(struct ext_super_block *sb, __u32 *seed,
		struct ext_bitmap_failure *failure)
{
	BUILD_BUG_ON(sizeof(struct ext_super_block) != EXT_SUPER_BLOCK_SIZE);
	BUILD_BUG_ON(offsetof(struct ext_super_block, s_checksum_type) != 0x175);
	BUILD_BUG_ON(offsetof(struct ext_super_block, s_backup_bgs) != 0x24c);
	BUILD_BUG_ON(offsetof(struct ext_super_block, s_checksum_seed) != 0x270);
	BUILD_BUG_ON(offsetof(struct ext_super_block, s_checksum) != 0x3fc);
	BUILD_BUG_ON(sizeof(struct ext_group_desc) != EXT_MIN_DESC_SIZE_64BIT);
	BUILD_BUG_ON(offsetof(struct ext_group_desc, bg_checksum) != 0x1e);
	BUILD_BUG_ON(offsetof(struct ext_group_desc, bg_block_bitmap_csum_lo) != 0x18);
	BUILD_BUG_ON(offsetof(struct ext_group_desc, bg_block_bitmap_csum_hi) != 0x38);

	if (le32_to_cpu(sb->s_feature_incompat) & EXT_FEATURE_INCOMPAT_RECOVER)
		return ext_bitmap_reject(failure, "journal recovery required", -1);
	if (le32_to_cpu(sb->s_last_orphan) ||
	    (le32_to_cpu(sb->s_feature_ro_compat) & EXT_FEATURE_RO_COMPAT_ORPHAN_PRESENT))
		return ext_bitmap_reject(failure, "orphan recovery pending", -1);
	if ((le32_to_cpu(sb->s_feature_compat) & ~EXT_BITMAP_COMPAT_SUPPORTED) ||
	    (le32_to_cpu(sb->s_feature_ro_compat) & ~EXT_BITMAP_RO_COMPAT_SUPPORTED) ||
	    (le32_to_cpu(sb->s_feature_incompat) & ~EXT_BITMAP_INCOMPAT_SUPPORTED))
		return ext_bitmap_reject(failure, "unsupported filesystem feature", -1);
	/* A count alone cannot authenticate allocation bits or pending recovery. */
	if (!ext_has_feature_metadata_csum(sb))
		return ext_bitmap_reject(failure, "metadata_csum is not enabled", -1);
	if (ext_has_feature_gdt_csum(sb) || sb->s_checksum_type != 1)
		return ext_bitmap_reject(failure, "unsupported metadata checksum format", -1);
	if (le16_to_cpu(sb->s_state) != EXT_VALID_FS)
		return ext_bitmap_reject(failure, "filesystem state is not clean", -1);
	if (le32_to_cpu(sb->s_checksum) != crc32c(~0U, (unsigned char *)sb,
			offsetof(struct ext_super_block, s_checksum)))
		return ext_bitmap_reject(failure, "superblock checksum mismatch", -1);
	*seed = ext_has_feature_csum_seed(sb) ? le32_to_cpu(sb->s_checksum_seed) :
		crc32c(~0U, sb->s_uuid, sizeof(sb->s_uuid));
	return true;
}

static bool ext_group_desc_csum_valid(struct ext_group_desc *gd,
		unsigned int group, unsigned short desc_size, __u32 seed,
		struct ext_bitmap_failure *failure)
{
	__le32 le_group = cpu_to_le32(group);
	size_t offset = offsetof(struct ext_group_desc, bg_checksum);
	__le16 zero = 0;
	__u32 csum;

	csum = crc32c(seed, (unsigned char *)&le_group, sizeof(le_group));
	csum = crc32c(csum, (unsigned char *)gd, offset);
	csum = crc32c(csum, (unsigned char *)&zero, sizeof(zero));
	offset += sizeof(zero);
	csum = crc32c(csum, (unsigned char *)gd + offset, desc_size - offset);
	if (le16_to_cpu(gd->bg_checksum) != (csum & 0xffff))
		return ext_bitmap_reject(failure, "group descriptor checksum mismatch", group);
	return true;
}

static bool ext_block_bitmap_csum_valid(struct ext_group_desc *gd,
		unsigned short desc_size, __u32 seed, const unsigned char *bitmap,
		unsigned int size, unsigned int group, struct ext_bitmap_failure *failure)
{
	__u32 expected = le16_to_cpu(gd->bg_block_bitmap_csum_lo);
	__u32 csum = crc32c(seed, bitmap, size);

	if (desc_size >= EXT_MIN_DESC_SIZE_64BIT)
		expected |= (__u32)le16_to_cpu(gd->bg_block_bitmap_csum_hi) << 16;
	else
		csum &= 0xffff;
	if (expected != csum)
		return ext_bitmap_reject(failure, "block bitmap checksum mismatch", group);
	return true;
}

static ULONGLONG ext_inode_bitmap(struct ext_super_block *sb,
		struct ext_group_desc *gd)
{
	return le32_to_cpu(gd->bg_inode_bitmap_lo) |
		(ext_has_feature_64bit(sb) ?
		 (ULONGLONG)le32_to_cpu(gd->bg_inode_bitmap_hi) << 32 : 0);
}

static ULONGLONG ext_inode_table(struct ext_super_block *sb,
		struct ext_group_desc *gd)
{
	return le32_to_cpu(gd->bg_inode_table_lo) |
		(ext_has_feature_64bit(sb) ?
		 (ULONGLONG)le32_to_cpu(gd->bg_inode_table_hi) << 32 : 0);
}

static bool ext_group_has_super(struct ext_super_block *sb, unsigned int group)
{
	unsigned int base;

	if (!group)
		return true;
	if (ext_has_feature_sparse_super2(sb))
		return group == le32_to_cpu(sb->s_backup_bgs[0]) ||
			group == le32_to_cpu(sb->s_backup_bgs[1]);
	if (group == 1 || !ext_has_feature_sparse_super(sb))
		return true;
	if (!(group & 1))
		return false;
	for (base = 3; base <= 7; base += 2) {
		unsigned int n = group;

		while (!(n % base))
			n /= base;
		if (n == 1)
			return true;
	}
	return false;
}

static bool ext_metadata_overlaps_base(struct ext_super_block *sb,
		struct ext_bitmap_geometry *geo, ULONGLONG first, ULONGLONG count)
{
	ULONGLONG end = first + count;
	ULONGLONG base_blocks = 1 + (ULONGLONG)geo->gdt_blocks +
		le16_to_cpu(sb->s_reserved_gdt_blocks);

	while (first < end) {
		unsigned int group = (first - geo->first_data_block) /
			geo->blocks_per_group;
		ULONGLONG group_first = geo->first_data_block +
			(ULONGLONG)group * geo->blocks_per_group;
		ULONGLONG next = group_first + geo->blocks_per_group;

		if (ext_group_has_super(sb, group) && first - group_first < base_blocks)
			return true;
		first = end < next ? end : next;
	}
	return false;
}

static bool ext_group_metadata_valid(struct ext_super_block *sb,
		struct ext_group_desc *gd, struct ext_bitmap_geometry *geo,
		unsigned int group, struct ext_bitmap_failure *failure)
{
	ULONGLONG first = geo->first_data_block;
	ULONGLONG end = geo->total_block;
	ULONGLONG bb = ext_block_bitmap(sb, gd);
	ULONGLONG ib = ext_inode_bitmap(sb, gd);
	ULONGLONG it = ext_inode_table(sb, gd);

	if (le16_to_cpu(gd->bg_flags) & ~EXT_BG_SUPPORTED)
		return ext_bitmap_reject(failure, "unsupported group flags", group);
	if (!ext_has_feature_flex_bg(sb)) {
		first += (ULONGLONG)group * geo->blocks_per_group;
		if (geo->blocks_per_group < end - first)
			end = first + geo->blocks_per_group;
	}
	if (bb < first || bb >= end || ib < first || ib >= end ||
	    it < first || it >= end || geo->inode_table_blocks > end - it)
		return ext_bitmap_reject(failure, "group metadata outside allowed range", group);
	if (bb == ib || (bb >= it && bb - it < geo->inode_table_blocks) ||
	    (ib >= it && ib - it < geo->inode_table_blocks))
		return ext_bitmap_reject(failure, "group metadata ranges overlap", group);
	if (ext_metadata_overlaps_base(sb, geo, bb, 1) ||
	    ext_metadata_overlaps_base(sb, geo, ib, 1) ||
	    ext_metadata_overlaps_base(sb, geo, it, geo->inode_table_blocks))
		return ext_bitmap_reject(failure, "group metadata overlaps superblock/GDT", group);
	return true;
}

/* Buffer bit zero is still first_data_block until the final shift. */
static bool ext_mark_uninit_metadata(PVOLUME_BITMAP_BUFFER bitmap,
		struct ext_group_desc *groups, struct ext_bitmap_geometry *geo,
		ULONGLONG first, ULONGLONG count, struct ext_bitmap_failure *failure)
{
	ULONGLONG bit, end;

	if (!count || first < geo->first_data_block || first >= geo->total_block ||
	    count > geo->total_block - first)
		return ext_bitmap_reject(failure, "metadata range exceeds filesystem", -1);
	bit = first - geo->first_data_block;
	end = bit + count;
	if (end > (ULONGLONG)bitmap->BitmapSize * BITS_PER_BYTE)
		return ext_bitmap_reject(failure, "metadata range exceeds bitmap buffer", -1);
	while (bit < end) {
		unsigned int group = bit / geo->blocks_per_group;
		ULONGLONG next = ((ULONGLONG)group + 1) * geo->blocks_per_group;
		ULONGLONG stop = end < next ? end : next;

		if (group >= geo->group_count)
			return ext_bitmap_reject(failure, "metadata group index out of range", -1);
		if (!(groups[group].bg_flags & cpu_to_le16(EXT_BG_BLOCK_UNINIT))) {
			/* A valid initialized bitmap must already reserve this metadata. */
			while (bit < stop) {
				if (!(bitmap->Buffer[bit / BITS_PER_BYTE] &
						(1U << (bit % BITS_PER_BYTE))))
					return ext_bitmap_reject(failure,
						"initialized bitmap omits required metadata", group);
				bit++;
				if (!(bit % (PAGE_SIZE * BITS_PER_BYTE)))
					cond_resched();
			}
			continue;
		}
		while (bit < stop && bit % BITS_PER_BYTE) {
			bitmap->Buffer[bit / BITS_PER_BYTE] |= 1U << (bit % BITS_PER_BYTE);
			bit++;
		}
		while (stop - bit >= BITS_PER_BYTE) {
			size_t bytes = (stop - bit) / BITS_PER_BYTE;

			if (bytes > PAGE_SIZE)
				bytes = PAGE_SIZE;
			memset(&bitmap->Buffer[bit / BITS_PER_BYTE], 0xff, bytes);
			bit += (ULONGLONG)bytes * BITS_PER_BYTE;
			cond_resched();
		}
		while (bit < stop) {
			bitmap->Buffer[bit / BITS_PER_BYTE] |= 1U << (bit % BITS_PER_BYTE);
			bit++;
		}
		cond_resched();
	}
	return true;
}

static bool ext_reconstruct_uninit_metadata(struct ext_super_block *sb,
		PVOLUME_BITMAP_BUFFER bitmap, struct ext_group_desc *groups,
		struct ext_bitmap_geometry *geo, struct ext_bitmap_failure *failure)
{
	unsigned int group;
	ULONGLONG base_blocks = 1 + (ULONGLONG)geo->gdt_blocks +
		le16_to_cpu(sb->s_reserved_gdt_blocks);

	for (group = 0; group < geo->group_count; group++) {
		ULONGLONG first = geo->first_data_block +
			(ULONGLONG)group * geo->blocks_per_group;
		ULONGLONG valid = geo->total_block - first;

		if (valid > geo->blocks_per_group)
			valid = geo->blocks_per_group;
		if (ext_group_has_super(sb, group)) {
			if (base_blocks > valid)
				return ext_bitmap_reject(failure, "superblock/GDT range exceeds group", group);
			if (!ext_mark_uninit_metadata(bitmap, groups, geo, first, base_blocks, failure))
				return false;
		}
		/* Include metadata owned by initialized groups, too (flex_bg). */
		if (!ext_mark_uninit_metadata(bitmap, groups, geo,
			ext_block_bitmap(sb, &groups[group]), 1, failure) ||
		    !ext_mark_uninit_metadata(bitmap, groups, geo,
			ext_inode_bitmap(sb, &groups[group]), 1, failure) ||
		    !ext_mark_uninit_metadata(bitmap, groups, geo,
			ext_inode_table(sb, &groups[group]), geo->inode_table_blocks, failure))
			return false;
		cond_resched();
	}
	/* All owners have now contributed; only then is a free-count check valid. */
	for (group = 0; group < geo->group_count; group++) {
		ULONGLONG bit = (ULONGLONG)group * geo->blocks_per_group;
		ULONGLONG valid = geo->total_block - geo->first_data_block - bit;
		unsigned int free;

		if (!(groups[group].bg_flags & cpu_to_le16(EXT_BG_BLOCK_UNINIT)))
			continue;
		if (valid > geo->blocks_per_group)
			valid = geo->blocks_per_group;
		free = ext_free_blocks(group, &bitmap->Buffer[bit / BITS_PER_BYTE],
			geo->blocks_per_group, geo->first_data_block, valid);
		if (free != ext_free_blocks_count(sb, &groups[group]))
			return ext_bitmap_reject(failure, "uninitialized group free count mismatch", group);
		cond_resched();
	}
	return true;
}

PVOLUME_BITMAP_BUFFER read_ext_bitmap(struct file *fd, struct ext_super_block *ext_sb)
{
	unsigned long group_count = 0;
	unsigned int group_no;
	unsigned int read_size, bitmap_read_size = 0;
	long long int bitmap_size;
	unsigned short desc_size;
	PVOLUME_BITMAP_BUFFER bitmap_buf = NULL;
	struct ext_group_desc *group_descs = NULL;
	unsigned char *block_bitmap = NULL;
	struct ext_bitmap_geometry geo;
	struct ext_bitmap_failure failure = { "unspecified EXT bitmap rejection", -1 };
	size_t group_descs_size = 0;
	__u32 csum_seed;
	ULONGLONG inode_bytes;
	unsigned int inode_size = le16_to_cpu(ext_sb->s_inode_size);
	unsigned long inodes_per_group = le32_to_cpu(ext_sb->s_inodes_per_group);
	ULONGLONG total_block;
	ssize_t ret;
	loff_t offset, group_desc_offset;
	unsigned long free_blocks_co = 0;	
	unsigned long bytes_per_block;
	unsigned long first_data_block = le32_to_cpu(ext_sb->s_first_data_block);
	unsigned long blocks_per_group = le32_to_cpu(ext_sb->s_blocks_per_group);

	
	if (ext_has_feature_meta_bg(ext_sb)) {
		bsr_info(74, BSR_LC_BITMAP, NO_OBJECT, "EXT_FEATURE_INCOMPAT_META_BG is set. fastsync not support");
		// TODO : support MEAT_BG
		failure.reason = "META_BG layout is not supported";
		goto fail_and_free;
	}
	
	/* bigalloc bits represent clusters, not individual blocks. */
	if (ext_has_feature_bigalloc(ext_sb)) {
		failure.reason = "BIGALLOC layout is not supported";
		goto fail_and_free;
	}

	if (!ext_bitmap_csum_seed(ext_sb, &csum_seed, &failure))
		goto fail_and_free;

	// get size of group descriptor
	if (ext_has_feature_64bit(ext_sb)) {
		if (!ext_sb->s_desc_size) {
			bsr_err(75, BSR_LC_BITMAP, NO_OBJECT, "Failed to read ext bitmap due to wrong s_desc_size");
			failure.reason = "invalid 64-bit descriptor size";
			goto fail_and_free;
		}

		desc_size = le16_to_cpu(ext_sb->s_desc_size);
		if (desc_size != EXT_MIN_DESC_SIZE_64BIT) {
			failure.reason = "unsupported 64-bit descriptor size";
			goto fail_and_free;
		}
	}
	else {
		desc_size = EXT_MIN_DESC_SIZE;
	}

	
	total_block = ext_blocks_count(ext_sb);
	if (!blocks_per_group || first_data_block >= total_block) {
		failure.reason = "invalid total/first block or group size";
		goto fail_and_free;
	}
	if (le32_to_cpu(ext_sb->s_log_block_size) > 6) {
		failure.reason = "invalid filesystem block size";
		goto fail_and_free;
	}
	bytes_per_block = EXT_BLOCK_SIZE(ext_sb);
	/* Group bitmaps must fit one block and concatenate on byte boundaries. */
	if (blocks_per_group > bytes_per_block * BITS_PER_BYTE ||
		blocks_per_group % BITS_PER_BYTE) {
		failure.reason = "invalid blocks per group";
		goto fail_and_free;
	}
	if ((total_block - first_data_block - 1) / blocks_per_group >=
		(unsigned int)-1) {
		failure.reason = "group count overflows supported range";
		goto fail_and_free;
	}
	group_count = (total_block - first_data_block - 1) / blocks_per_group + 1;

	/* All derived seeks must fit loff_t; reject unsupported or corrupt geometry. */
	if (first_data_block != (bytes_per_block == EXT_MIN_BLOCK_SIZE ? 1 : 0)) {
		failure.reason = "invalid first data block";
		goto fail_and_free;
	}
	if (total_block > (~(ULONGLONG)0 >> 1) / bytes_per_block) {
		failure.reason = "filesystem byte size exceeds seek range";
		goto fail_and_free;
	}
	if (le32_to_cpu(ext_sb->s_rev_level) > 1) {
		failure.reason = "unsupported filesystem revision";
		goto fail_and_free;
	}
	if (inode_size < 128 || inode_size > bytes_per_block ||
	    (inode_size & (inode_size - 1)) || !inodes_per_group ||
	    inodes_per_group > bytes_per_block * BITS_PER_BYTE ||
	    inodes_per_group % (bytes_per_block / inode_size) ||
	    !le32_to_cpu(ext_sb->s_inodes_count) ||
	    le32_to_cpu(ext_sb->s_inodes_count) > (ULONGLONG)group_count * inodes_per_group) {
		failure.reason = "invalid inode geometry";
		goto fail_and_free;
	}
	if ((ULONGLONG)group_count > (size_t)-1 / sizeof(*group_descs)) {
		failure.reason = "descriptor cache size overflows address space";
		goto fail_and_free;
	}
	inode_bytes = (ULONGLONG)inodes_per_group * inode_size;
	geo.inode_table_blocks = inode_bytes / bytes_per_block +
		!!(inode_bytes % bytes_per_block);
	if (!geo.inode_table_blocks || geo.inode_table_blocks > blocks_per_group) {
		failure.reason = "invalid inode table length";
		goto fail_and_free;
	}
	geo.total_block = total_block;
	geo.first_data_block = first_data_block;
	geo.blocks_per_group = blocks_per_group;
	geo.group_count = group_count;
	geo.gdt_blocks = group_count / (bytes_per_block / desc_size) +
		!!(group_count % (bytes_per_block / desc_size));
	if (1 + (ULONGLONG)geo.gdt_blocks +
	    le16_to_cpu(ext_sb->s_reserved_gdt_blocks) > blocks_per_group ||
	    1 + (ULONGLONG)geo.gdt_blocks > total_block - first_data_block) {
		failure.reason = "superblock/GDT geometry exceeds filesystem or group";
		goto fail_and_free;
	}
	if (ext_has_feature_sparse_super2(ext_sb) &&
	    (le32_to_cpu(ext_sb->s_backup_bgs[0]) >= group_count ||
	     le32_to_cpu(ext_sb->s_backup_bgs[1]) >= group_count)) {
		failure.reason = "sparse_super2 backup group out of range";
		goto fail_and_free;
	}
	group_descs_size = (size_t)group_count * sizeof(*group_descs);

	bitmap_size = total_block / BITS_PER_BYTE + !!(total_block % BITS_PER_BYTE);
	if ((ULONGLONG)bitmap_size > (size_t)-1 - sizeof(VOLUME_BITMAP_BUFFER)) {
		failure.reason = "bitmap size overflows address space";
		goto fail_and_free;
	}
	// fix to execute vmalloc() when kmalloc() fails
	bitmap_buf = (PVOLUME_BITMAP_BUFFER)bsr_kvmalloc(sizeof(VOLUME_BITMAP_BUFFER) + bitmap_size, GFP_ATOMIC|__GFP_NOWARN);

	if (bitmap_buf == NULL) {
		bsr_err(58, BSR_LC_MEMORY, NO_OBJECT, "Failed to read ext bitmap due to failure to allocate %d size memory for bitmap buffer", (sizeof(VOLUME_BITMAP_BUFFER) + bitmap_size));
		failure.reason = "bitmap allocation failed";
		goto fail_and_free;
	}


	bitmap_buf->BitmapSize = bitmap_size;
	memset(bitmap_buf->Buffer, 0, bitmap_buf->BitmapSize);

	group_descs = bsr_kvmalloc(group_descs_size, GFP_ATOMIC|__GFP_NOWARN);
	if (!group_descs) {
		failure.reason = "descriptor cache allocation failed";
		goto fail_and_free;
	}
	memset(group_descs, 0, group_descs_size);

	/* The checksum covers the full group, including the last group's padding. */
	bitmap_read_size = blocks_per_group / BITS_PER_BYTE;
	block_bitmap = bsr_kvmalloc(bitmap_read_size, GFP_ATOMIC|__GFP_NOWARN);
	if (!block_bitmap) {
		failure.reason = "bitmap checksum buffer allocation failed";
		goto fail_and_free;
	}

	if (debug_fast_sync) {
		bsr_info(109, BSR_LC_BITMAP, NO_OBJECT, "=============================");
		bsr_info(110, BSR_LC_BITMAP, NO_OBJECT, "first_data_block : %lu ", first_data_block);
		bsr_info(111, BSR_LC_BITMAP, NO_OBJECT, "total block count : %llu ", total_block);	
		bsr_info(112, BSR_LC_BITMAP, NO_OBJECT, "blocks_per_group : %lu ", blocks_per_group);
		bsr_info(113, BSR_LC_BITMAP, NO_OBJECT, "group descriptor size : %u ", desc_size);
		bsr_info(114, BSR_LC_BITMAP, NO_OBJECT, "block size : %lu ", bytes_per_block);
		bsr_info(115, BSR_LC_BITMAP, NO_OBJECT, "bitmap size : %lld ", bitmap_size);
		bsr_info(116, BSR_LC_BITMAP, NO_OBJECT, "group count : %lu ", group_count);
		bsr_info(117, BSR_LC_BITMAP, NO_OBJECT, "=============================");
	}

	group_desc_offset = (ULONGLONG)bytes_per_block * (first_data_block + 1);
	read_size = bytes_per_block;

	for (group_no = 0; group_no < group_count; group_no++) {
		struct ext_group_desc group_desc= {0,};
		unsigned int used = 0;
		unsigned int free = 0;
		ULONGLONG first_block = 0;
		ULONGLONG last_block = 0;
		ULONGLONG bitmap_offset;
		bool block_uninit = false;
		unsigned long long bg_block_bitmap;
		unsigned int bg_free_blocks_count;
		
		failure.group = group_no;
		first_block = (ULONGLONG)group_no * blocks_per_group + first_data_block;
		last_block = first_block + (blocks_per_group - 1);
		if (last_block > total_block - 1) {
			last_block = total_block - 1;
		}

		offset = fd->f_op->llseek(fd, group_desc_offset + (ULONGLONG)group_no * desc_size, SEEK_SET);
		if (offset < 0) {
			bsr_err(76, BSR_LC_BITMAP, NO_OBJECT, "Failed to read ext bitmap due to failure to lseek group_descriptor (err=%lld)", offset);
			failure.reason = "group descriptor seek failed";
			goto fail_and_free;
		}

		// read group descriptor
		ret = bsr_read(fd, (char *)&group_desc, desc_size, &fd->f_pos);
		if (ret < 0 || ret != desc_size) {
			bsr_err(77, BSR_LC_BITMAP, NO_OBJECT, "Failed to read ext bitmap due to failure to read group_descriptor (err=%ld)", ret);
			failure.reason = "group descriptor read failed or short";
			goto fail_and_free;
		}	
		
		if (!ext_group_desc_csum_valid(&group_desc, group_no,
			desc_size, csum_seed, &failure) ||
		    !ext_group_metadata_valid(ext_sb, &group_desc, &geo, group_no, &failure))
			goto fail_and_free;
		group_descs[group_no] = group_desc;
		block_uninit = group_desc.bg_flags & cpu_to_le16(EXT_BG_BLOCK_UNINIT);
		if (block_uninit && !group_no) {
			failure.reason = "group zero marked BLOCK_UNINIT";
			goto fail_and_free;
		}
		bg_block_bitmap = ext_block_bitmap(ext_sb, &group_desc);
		bg_free_blocks_count = ext_free_blocks_count(ext_sb, &group_desc);
		if (bg_free_blocks_count > last_block - first_block + 1) {
			failure.reason = "group free count exceeds valid blocks";
			goto fail_and_free;
		}

		if (!bg_block_bitmap) {
			bsr_err(78, BSR_LC_BITMAP, NO_OBJECT, "Failed to read ext bitmap due to failure to read bg_block_bitmap");
			failure.reason = "zero block bitmap address";
			goto fail_and_free;
		}
		
		if (debug_fast_sync) {
			bsr_info(79, BSR_LC_BITMAP, NO_OBJECT, "Group %u (Blocks %llu ~ %llu) ", group_no, first_block, last_block);
			bsr_info(80, BSR_LC_BITMAP, NO_OBJECT, "block bitmap : %llu", bg_block_bitmap);
			bsr_info(81, BSR_LC_BITMAP, NO_OBJECT, "block bitmap offset : %llu", bg_block_bitmap * bytes_per_block);
		}


		if (block_uninit) {
			if (debug_fast_sync) {
				bsr_info(82, BSR_LC_BITMAP, NO_OBJECT, "reconstruct BLOCK_UNINIT group metadata");
				bsr_info(83, BSR_LC_BITMAP, NO_OBJECT, "=============================");
				free_blocks_co += bg_free_blocks_count;
			}
			cond_resched();
			continue;
		}

		/* Only the valid group bits belong in the concatenated result. */
		bitmap_offset = (first_block - first_data_block) / BITS_PER_BYTE;
		read_size = (last_block - first_block) / BITS_PER_BYTE + 1;
		if (!read_size || read_size > bytes_per_block ||
			bitmap_offset >= (ULONGLONG)bitmap_size ||
			read_size > (ULONGLONG)bitmap_size - bitmap_offset) {
			failure.reason = "bitmap output range out of bounds";
			goto fail_and_free;
		}

		// Move position to bitmap block
		offset = fd->f_op->llseek(fd, bg_block_bitmap * bytes_per_block, SEEK_SET);
		if (offset < 0) {
			bsr_err(84, BSR_LC_BITMAP, NO_OBJECT, "Failed to read ext bitmap due to failure to lseek bitmap_block (err=%lld)", offset);
			failure.reason = "block bitmap seek failed";
			goto fail_and_free;
		}

		/* Validate before copying only the valid bits into the result tail. */
		ret = bsr_read(fd, (char *)block_bitmap, bitmap_read_size, &fd->f_pos);
		if (ret < 0 || ret != bitmap_read_size) {
			bsr_err(85, BSR_LC_BITMAP, NO_OBJECT, "Failed to read ext bitmap due to failure to read bitmap_block (err=%ld)", ret);
			failure.reason = "block bitmap read failed or short";
			goto fail_and_free;
		}

		if (!ext_block_bitmap_csum_valid(&group_desc, desc_size, csum_seed,
				block_bitmap, bitmap_read_size, group_no, &failure))
			goto fail_and_free;
		memcpy(&bitmap_buf->Buffer[bitmap_offset], block_bitmap, read_size);

		/* inconsistent counts invalidate the whole bitmap. */
		free = ext_free_blocks(group_no, &bitmap_buf->Buffer[bitmap_offset],
						blocks_per_group,
						first_data_block, 
						last_block - first_block + 1);

		if (free != bg_free_blocks_count) {
			failure.reason = "initialized group free count mismatch";
			if (debug_fast_sync) {
				bsr_info(88, BSR_LC_BITMAP, NO_OBJECT, "mismatch free block count : %d bg_free_blocks_count : %d", free, bg_free_blocks_count);
				bsr_info(88, BSR_LC_BITMAP, NO_OBJECT, "all blocks require full synchronization or verification");
				bsr_info(89, BSR_LC_BITMAP, NO_OBJECT, "=============================");
			}
			goto fail_and_free;
		}
		else {
			if (debug_fast_sync) {
				bsr_info(86, BSR_LC_BITMAP, NO_OBJECT, "read bitmap_block (%ld)", ret);
				used = ext_used_blocks(group_no, &bitmap_buf->Buffer[bitmap_offset],
								blocks_per_group,
								first_data_block,
								last_block - first_block + 1);
				bsr_info(87, BSR_LC_BITMAP, NO_OBJECT, "used block count : %d", used);
				bsr_info(88, BSR_LC_BITMAP, NO_OBJECT, "free block count : %d", free);
				bsr_info(89, BSR_LC_BITMAP, NO_OBJECT, "=============================");
				free_blocks_co += free;
			}
		}

		// cpu occupancy prevention
		cond_resched();

	}
	if (debug_fast_sync) {
		bsr_info(90, BSR_LC_BITMAP, NO_OBJECT, "free_blocks : %lu", free_blocks_co);
	}

	/* No later bitmap read may overwrite metadata contributed by another group. */
	if (!ext_reconstruct_uninit_metadata(ext_sb, bitmap_buf, group_descs, &geo, &failure))
		goto fail_and_free;
	sub_kvmalloc_mem_usage(group_descs, group_descs_size);
	kvfree(group_descs);
	group_descs = NULL;
	sub_kvmalloc_mem_usage(block_bitmap, bitmap_read_size);
	kvfree(block_bitmap);
	block_bitmap = NULL;

	/* group bitmaps start at first_data_block, not block zero. */
	if (first_data_block) {
		unsigned long byte_shift = first_data_block / BITS_PER_BYTE;
		unsigned int bit_shift = first_data_block % BITS_PER_BYTE;
		ULONGLONG i;

		/* Move toward higher block numbers without overwriting the source. */
		for (i = bitmap_size; i > 0; ) {
			unsigned char value = 0;

			--i;
			if (i >= byte_shift) {
				value = (unsigned char)bitmap_buf->Buffer[i - byte_shift] << bit_shift;
				if (bit_shift && i > byte_shift)
					value |= (unsigned char)bitmap_buf->Buffer[i - byte_shift - 1] >>
						(BITS_PER_BYTE - bit_shift);
			}
			bitmap_buf->Buffer[i] = value;
			if (!(i % PAGE_SIZE))
				cond_resched();
		}

		/* Include the reserved prefix and discard bits beyond the filesystem. */
		memset(bitmap_buf->Buffer, 0xff, byte_shift);
		bitmap_buf->Buffer[byte_shift] |= (1U << bit_shift) - 1;
	}
	if (total_block % BITS_PER_BYTE)
		bitmap_buf->Buffer[bitmap_size - 1] &=
			(1U << (total_block % BITS_PER_BYTE)) - 1;

	return bitmap_buf;

fail_and_free:
	bsr_warn(156, BSR_LC_BITMAP, NO_OBJECT,
		"EXT allocation bitmap rejected; full synchronization or verification required (reason=%s, group=%lld)",
		failure.reason, failure.group);
	if (block_bitmap) {
		sub_kvmalloc_mem_usage(block_bitmap, bitmap_read_size);
		kvfree(block_bitmap);
	}
	if (group_descs) {
		sub_kvmalloc_mem_usage(group_descs, group_descs_size);
		kvfree(group_descs);
	}
	if (bitmap_buf != NULL) {
		sub_kvmalloc_mem_usage(bitmap_buf, sizeof(VOLUME_BITMAP_BUFFER) + bitmap_buf->BitmapSize);
		kvfree(bitmap_buf);
		bitmap_buf = NULL;
	}
	
	return NULL;
}

bool is_ext_fs(struct ext_super_block *ext_sb)
{
	if (le16_to_cpu(ext_sb->s_magic) == EXT_SUPER_MAGIC && 
		le32_to_cpu(ext_sb->s_blocks_count_lo) > 0 && 
		le32_to_cpu(ext_sb->s_blocks_per_group) > 0 && 
		le32_to_cpu(ext_sb->s_inodes_per_group) > 0 &&
		le16_to_cpu(ext_sb->s_inode_size) > 0  && 
		le32_to_cpu(ext_sb->s_log_block_size) <= 6 &&
		EXT_BLOCK_SIZE(ext_sb) > 0) {
		return true;
	}

	return false;
}

#endif
