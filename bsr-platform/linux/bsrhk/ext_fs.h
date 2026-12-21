#ifdef _LIN_FAST_SYNC
/*
 * Structure of the super block
 * 
 * from fs/ext4/ext4.h
 */

struct ext_super_block {
/*00*/	__le32	s_inodes_count;		/* Inodes count */
		__le32	s_blocks_count_lo;	/* Blocks count */
		__le32	s_r_blocks_count_lo;	/* Reserved blocks count */
		__le32	s_free_blocks_count_lo;	/* Free blocks count */
/*10*/	__le32	s_free_inodes_count;	/* Free inodes count */
		__le32	s_first_data_block;	/* First Data Block */
		__le32	s_log_block_size;	/* Block size */
		__le32	s_obso_log_frag_size;	/* Obsoleted fragment size */
/*20*/	__le32	s_blocks_per_group;	/* # Blocks per group */
		__le32	s_obso_frags_per_group;	/* Obsoleted fragments per group */
		__le32	s_inodes_per_group;	/* # Inodes per group */
		__le32	s_mtime;		/* Mount time */
/*30*/	__le32	s_wtime;		/* Write time */
		__le16	s_mnt_count;		/* Mount count */
		__le16	s_max_mnt_count;	/* Maximal mount count */
		__le16	s_magic;		/* Magic signature */
		__le16	s_state;		/* File system state */
		__le16	s_errors;		/* Behaviour when detecting errors */
		__le16	s_minor_rev_level;	/* minor revision level */
/*40*/	__le32	s_lastcheck;		/* time of last check */
		__le32	s_checkinterval;	/* max. time between checks */
		__le32	s_creator_os;		/* OS */
		__le32	s_rev_level;		/* Revision level */
/*50*/	__le16	s_def_resuid;		/* Default uid for reserved blocks */
		__le16	s_def_resgid;		/* Default gid for reserved blocks */
		/*
		* These fields are for EXT4_DYNAMIC_REV superblocks only.
		*
		* Note: the difference between the compatible feature set and
		* the incompatible feature set is that if there is a bit set
		* in the incompatible feature set that the kernel doesn't
		* know about, it should refuse to mount the filesystem.
		*
		* e2fsck's requirements are more strict; if it doesn't know
		* about a feature in either the compatible or incompatible
		* feature set, it must abort and not try to meddle with
		* things it doesn't understand...
		*/
		__le32	s_first_ino;		/* First non-reserved inode */
		__le16  s_inode_size;		/* size of inode structure */
		__le16	s_block_group_nr;	/* block group # of this superblock */
		__le32	s_feature_compat;	/* compatible feature set */
/*60*/	__le32	s_feature_incompat;	/* incompatible feature set */
		__le32	s_feature_ro_compat;	/* readonly-compatible feature set */
/*68*/	__u8	s_uuid[16];		/* 128-bit uuid for volume */
/*78*/	char	s_volume_name[16];	/* volume name */
/*88*/	char	s_last_mounted[64];	/* directory where last mounted */
/*C8*/	__le32	s_algorithm_usage_bitmap; /* For compression */
		/*
		* Performance hints.  Directory preallocation should only
		* happen if the EXT4_FEATURE_COMPAT_DIR_PREALLOC flag is on.
		*/
		__u8	s_prealloc_blocks;	/* Nr of blocks to try to preallocate*/
		__u8	s_prealloc_dir_blocks;	/* Nr to preallocate for dirs */
		__le16	s_reserved_gdt_blocks;	/* Per group desc for online growth */
		/*
		* Journaling support valid if EXT4_FEATURE_COMPAT_HAS_JOURNAL set.
		*/
/*D0*/	__u8	s_journal_uuid[16];	/* uuid of journal superblock */
/*E0*/	__le32	s_journal_inum;		/* inode number of journal file */
		__le32	s_journal_dev;		/* device number of journal file */
		__le32	s_last_orphan;		/* start of list of inodes to delete */
		__le32	s_hash_seed[4];		/* HTREE hash seed */
		__u8	s_def_hash_version;	/* Default hash version to use */
		__u8	s_jnl_backup_type;
		__le16  s_desc_size;		/* size of group descriptor */
/*100*/	__le32	s_default_mount_opts;
		__le32	s_first_meta_bg;	/* First metablock block group */
		__le32	s_mkfs_time;		/* When the filesystem was created */
		__le32	s_jnl_blocks[17];	/* Backup of the journal inode */
		/* 64bit support valid if EXT4_FEATURE_COMPAT_64BIT */
/*150*/	__le32	s_blocks_count_hi;	/* Blocks count */
		__le32	s_r_blocks_count_hi;	/* Reserved blocks count */
		__le32	s_free_blocks_count_hi;	/* Free blocks count */
		__le16	s_min_extra_isize;	/* All inodes have at least # bytes */
		__le16	s_want_extra_isize; 	/* New inodes should reserve # bytes */
		__le32	s_flags;		/* Miscellaneous flags */
		__le16  s_raid_stride;		/* RAID stride */
		__le16  s_mmp_interval;         /* # seconds to wait in MMP checking */
		__le64  s_mmp_block;            /* Block for multi-mount protection */
		__le32  s_raid_stripe_width;    /* blocks on all data disks (N*stride)*/
		__u8	s_log_groups_per_flex;  /* FLEX_BG group size */
		__u8	s_checksum_type;	/* Metadata checksum algorithm */
		__le16  s_reserved_pad;
		__le64	s_kbytes_written;	/* nr of lifetime kilobytes written */
		__le32	s_snapshot_inum;	/* Inode number of active snapshot */
		__le32	s_snapshot_id;		/* sequential ID of active snapshot */
		__le64	s_snapshot_r_blocks_count; /* reserved blocks for active
							snapshot's future use */
		__le32	s_snapshot_list;	/* inode number of the head of the
						on-disk snapshot list */
		__le32	s_error_count;		/* number of fs errors */
		__le32	s_first_error_time;	/* first time an error happened */
		__le32	s_first_error_ino;	/* inode involved in first error */
		__le64	s_first_error_block;	/* block involved of first error */
		__u8	s_first_error_func[32];	/* function where the error happened */
		__le32	s_first_error_line;	/* line number where error happened */
		__le32	s_last_error_time;	/* most recent time of an error */
		__le32	s_last_error_ino;	/* inode involved in last error */
		__le32	s_last_error_line;	/* line number where error happened */
		__le64	s_last_error_block;	/* block involved of last error */
		__u8	s_last_error_func[32];	/* function where the error happened */
		__u8	s_mount_opts[64];
		__le32	s_reserved_before_backup[3];
/*24C*/	__le32	s_backup_bgs[2];	/* sparse_super2 backup groups */
		__le32	s_reserved_before_csum_seed[7];
/*270*/	__le32	s_checksum_seed;	/* Metadata checksum seed */
		__le32	s_reserved[98];
/*3FC*/	__le32	s_checksum;		/* Superblock CRC32C */
};


/*
 * Structure of a blocks group descriptor
 * 
 *  from fs/ext4/ext4.h
 * 
 */
struct ext_group_desc {
		__le32	bg_block_bitmap_lo;	/* Blocks bitmap block */
		__le32	bg_inode_bitmap_lo;	/* Inodes bitmap block */
		__le32	bg_inode_table_lo;	/* Inodes table block */
		__le16	bg_free_blocks_count_lo;/* Free blocks count */
		__le16	bg_free_inodes_count_lo;/* Free inodes count */
		__le16	bg_used_dirs_count_lo;	/* Directories count */
		__le16	bg_flags;		/* EXT4_BG_flags (INODE_UNINIT, etc) */
		__le32	bg_exclude_bitmap_lo;
		__le16	bg_block_bitmap_csum_lo;
		__le16	bg_inode_bitmap_csum_lo;
		__le16  bg_itable_unused_lo;	/* Unused inodes count */
		__le16  bg_checksum;		/* crc16(sb_uuid+group+desc) */
		__le32	bg_block_bitmap_hi;	/* Blocks bitmap block MSB */
		__le32	bg_inode_bitmap_hi;	/* Inodes bitmap block MSB */
		__le32	bg_inode_table_hi;	/* Inodes table block MSB */
		__le16	bg_free_blocks_count_hi;/* Free blocks count MSB */
		__le16	bg_free_inodes_count_hi;/* Free inodes count MSB */
		__le16	bg_used_dirs_count_hi;	/* Directories count MSB */
		__le16  bg_itable_unused_hi;    /* Unused inodes count MSB */
		__le32	bg_exclude_bitmap_hi;
		__le16	bg_block_bitmap_csum_hi;
		__le16	bg_inode_bitmap_csum_hi;
		__u32	bg_reserved;
};




#define EXT_FEATURE_COMPAT_DIR_PREALLOC	0x0001
#define EXT_FEATURE_COMPAT_HAS_JOURNAL	0x0004
#define EXT_FEATURE_COMPAT_EXT_ATTR	0x0008
#define EXT_FEATURE_COMPAT_RESIZE_INODE	0x0010
#define EXT_FEATURE_COMPAT_DIR_INDEX	0x0020
#define EXT_FEATURE_COMPAT_SPARSE_SUPER2	0x0200
#define EXT_FEATURE_COMPAT_FAST_COMMIT	0x0400
#define EXT_FEATURE_COMPAT_STABLE_INODES	0x0800
#define EXT_FEATURE_COMPAT_ORPHAN_FILE	0x1000

#define EXT_FEATURE_RO_COMPAT_SPARSE_SUPER	0x0001
#define EXT_FEATURE_RO_COMPAT_LARGE_FILE	0x0002
#define EXT_FEATURE_RO_COMPAT_HUGE_FILE	0x0008
#define EXT_FEATURE_RO_COMPAT_GDT_CSUM	0x0010
#define EXT_FEATURE_RO_COMPAT_DIR_NLINK	0x0020
#define EXT_FEATURE_RO_COMPAT_EXTRA_ISIZE	0x0040
#define EXT_FEATURE_RO_COMPAT_QUOTA	0x0100
#define EXT_FEATURE_RO_COMPAT_BIGALLOC	0x0200
#define EXT_FEATURE_RO_COMPAT_METADATA_CSUM	0x0400
#define EXT_FEATURE_RO_COMPAT_READONLY	0x1000
#define EXT_FEATURE_RO_COMPAT_PROJECT	0x2000
#define EXT_FEATURE_RO_COMPAT_VERITY	0x8000
#define EXT_FEATURE_RO_COMPAT_ORPHAN_PRESENT	0x10000

#define EXT_FEATURE_INCOMPAT_FILETYPE	0x0002
#define EXT_FEATURE_INCOMPAT_RECOVER	0x0004
#define EXT_FEATURE_INCOMPAT_JOURNAL_DEV	0x0008 /* Journal device */
#define EXT_FEATURE_INCOMPAT_META_BG	0x0010
#define EXT_FEATURE_INCOMPAT_EXTENTS	0x0040
#define EXT_FEATURE_INCOMPAT_64BIT	0x0080
#define EXT_FEATURE_INCOMPAT_MMP		0x0100
#define EXT_FEATURE_INCOMPAT_FLEX_BG	0x0200
#define EXT_FEATURE_INCOMPAT_EA_INODE	0x0400
#define EXT_FEATURE_INCOMPAT_CSUM_SEED	0x2000
#define EXT_FEATURE_INCOMPAT_LARGEDIR	0x4000
#define EXT_FEATURE_INCOMPAT_INLINE_DATA	0x8000
#define EXT_FEATURE_INCOMPAT_ENCRYPT	0x10000
#define EXT_FEATURE_INCOMPAT_CASEFOLD	0x20000

/* These features retain the block bitmap and fixed metadata layout used here. */
#define EXT_BITMAP_COMPAT_SUPPORTED (EXT_FEATURE_COMPAT_DIR_PREALLOC | \
	EXT_FEATURE_COMPAT_HAS_JOURNAL | EXT_FEATURE_COMPAT_EXT_ATTR | \
	EXT_FEATURE_COMPAT_RESIZE_INODE | EXT_FEATURE_COMPAT_DIR_INDEX | \
	EXT_FEATURE_COMPAT_SPARSE_SUPER2 | EXT_FEATURE_COMPAT_FAST_COMMIT | \
	EXT_FEATURE_COMPAT_STABLE_INODES | EXT_FEATURE_COMPAT_ORPHAN_FILE)
#define EXT_BITMAP_RO_COMPAT_SUPPORTED (EXT_FEATURE_RO_COMPAT_SPARSE_SUPER | \
	EXT_FEATURE_RO_COMPAT_LARGE_FILE | EXT_FEATURE_RO_COMPAT_HUGE_FILE | \
	EXT_FEATURE_RO_COMPAT_GDT_CSUM | EXT_FEATURE_RO_COMPAT_DIR_NLINK | \
	EXT_FEATURE_RO_COMPAT_EXTRA_ISIZE | EXT_FEATURE_RO_COMPAT_QUOTA | \
	EXT_FEATURE_RO_COMPAT_METADATA_CSUM | EXT_FEATURE_RO_COMPAT_READONLY | \
	EXT_FEATURE_RO_COMPAT_PROJECT | EXT_FEATURE_RO_COMPAT_VERITY | \
	EXT_FEATURE_RO_COMPAT_ORPHAN_PRESENT)
#define EXT_BITMAP_INCOMPAT_SUPPORTED (EXT_FEATURE_INCOMPAT_FILETYPE | \
	EXT_FEATURE_INCOMPAT_EXTENTS | \
	EXT_FEATURE_INCOMPAT_64BIT | EXT_FEATURE_INCOMPAT_MMP | \
	EXT_FEATURE_INCOMPAT_FLEX_BG | EXT_FEATURE_INCOMPAT_EA_INODE | \
	EXT_FEATURE_INCOMPAT_CSUM_SEED | EXT_FEATURE_INCOMPAT_LARGEDIR | \
	EXT_FEATURE_INCOMPAT_INLINE_DATA | EXT_FEATURE_INCOMPAT_ENCRYPT | \
	EXT_FEATURE_INCOMPAT_CASEFOLD)



#define EXT_FEATURE_COMPAT_FUNCS(name, flagname) \
static inline bool ext_has_feature_##name(struct ext_super_block *sb) \
{ \
	return ((sb->s_feature_compat & \
		cpu_to_le32(EXT_FEATURE_COMPAT_##flagname)) != 0); \
} \

#define EXT_FEATURE_RO_COMPAT_FUNCS(name, flagname) \
static inline bool ext_has_feature_##name(struct ext_super_block *sb) \
{ \
	return ((sb->s_feature_ro_compat & \
		cpu_to_le32(EXT_FEATURE_RO_COMPAT_##flagname)) != 0); \
} \

#define EXT_FEATURE_INCOMPAT_FUNCS(name, flagname) \
static inline bool ext_has_feature_##name(struct ext_super_block *sb) \
{ \
	return ((sb->s_feature_incompat & \
		cpu_to_le32(EXT_FEATURE_INCOMPAT_##flagname)) != 0); \
} \


EXT_FEATURE_COMPAT_FUNCS(has_journal,		HAS_JOURNAL)
EXT_FEATURE_COMPAT_FUNCS(sparse_super2,	SPARSE_SUPER2)

EXT_FEATURE_RO_COMPAT_FUNCS(bigalloc,		BIGALLOC)
EXT_FEATURE_RO_COMPAT_FUNCS(sparse_super,	SPARSE_SUPER)
EXT_FEATURE_RO_COMPAT_FUNCS(gdt_csum,		GDT_CSUM)
EXT_FEATURE_RO_COMPAT_FUNCS(metadata_csum,	METADATA_CSUM)


EXT_FEATURE_INCOMPAT_FUNCS(journal_dev,	JOURNAL_DEV)
EXT_FEATURE_INCOMPAT_FUNCS(meta_bg,		META_BG)
EXT_FEATURE_INCOMPAT_FUNCS(64bit,		64BIT)
EXT_FEATURE_INCOMPAT_FUNCS(flex_bg,		FLEX_BG)
EXT_FEATURE_INCOMPAT_FUNCS(csum_seed,		CSUM_SEED)


#define EXT_MIN_BLOCK_SIZE		1024
#define EXT_BLOCK_SIZE(s)		(EXT_MIN_BLOCK_SIZE << le32_to_cpu((s)->s_log_block_size))

#define EXT_MIN_DESC_SIZE		32
#define EXT_MIN_DESC_SIZE_64BIT		64

#define EXT_SUPER_BLOCK_OFFSET		1024
#define EXT_SUPER_BLOCK_SIZE		1024
#define EXT_VALID_FS			0x0001
#define EXT_SUPER_MAGIC				0xEF53		/* EXT2_SUPER_MAGIC, EXT3_SUPER_MAGIC, EXT4_SUPER_MAGIC*/


#define EXT_BG_INODE_UNINIT	0x0001
#define EXT_BG_BLOCK_UNINIT	0x0002	/* Block bitmap not in use */
#define EXT_BG_INODE_ZEROED	0x0004
#define EXT_BG_SUPPORTED (EXT_BG_INODE_UNINIT | EXT_BG_BLOCK_UNINIT | \
	EXT_BG_INODE_ZEROED)

inline unsigned long long ext_blocks_count(struct ext_super_block *es);
unsigned long long ext_block_bitmap(struct ext_super_block *sb,
			       struct ext_group_desc *bg);
int ext_used_blocks(unsigned int group, char * bitmap,
			unsigned int nbytes, unsigned int offset, unsigned int count);
int ext_free_blocks(unsigned int group, char * bitmap,
			unsigned int nbytes, unsigned int offset, unsigned int count);
PVOLUME_BITMAP_BUFFER read_ext_bitmap(struct file *fd, struct ext_super_block *ext_sb);
bool is_ext_fs(struct ext_super_block *ext_sb);

#endif