/*
 * QTEE 5.2.0 CBO Listener Services for libgoodix_qtee:
 *   - FS   (0x000a): POSIX file/dir ops, remapping /data/vendor_de/0/fpdata -> storage_dir
 *   - GPFS (0x7000): GP secure storage file ops, mapped under <storage_dir>/gpfs_{data,persist}
 *   - Time (0x000b): UTC/systime/ms clock callbacks
 *   - RPMB (0x2000): UFS BSG RPMB SCSI SECURITY_PROTOCOL_OUT/IN (logged when invoked)
 *
 * Wire message layouts match Qualcomm's BSD-3-Clause minkipc listener specs.
 * SPDX-License-Identifier: LGPL-2.1-or-later
 */

#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include <ctype.h>
#include <dirent.h>
#include <endian.h>
#include <errno.h>
#include <fcntl.h>
#include <libgen.h>
#include <limits.h>
#include <linux/bsg.h>
#include <pthread.h>
#include <scsi/scsi_bsg_ufs.h>
#include <scsi/sg.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <sys/statfs.h>
#include <time.h>
#include <unistd.h>

#include "qtee_internal.h"

/* ============================================================================
 * Shared Listener Buffer Sizes & Wire Constants
 * ========================================================================== */

#define TZ_CM_MAX_NAME_LEN      256
#define TZ_CM_MAX_DATA_LEN      20000
#define TZ_MAX_BUF_LEN          (TZ_CM_MAX_DATA_LEN + 40)

#define FS_SERVICE_BUF_LEN      (20 * 1024)
#define TIME_SERVICE_BUF_LEN    (20 * 1024)
#define RPMB_SERVICE_BUF_LEN    (24 * 1024)
#define GPFS_SERVICE_BUF_LEN    (504 * 1024)
#define GPFS_WRITE_HDR_LEN      272U
#define TZ_GPFS_FILE_SIZE       (GPFS_SERVICE_BUF_LEN - GPFS_WRITE_HDR_LEN)
#define GP_FS_VERSION           2U

/* ============================================================================
 * FS Listener (0x0a) Wire Structs
 * ========================================================================== */

enum {
	TZ_FS_MSG_CMD_FILE_START       = 0x201,
	TZ_FS_MSG_CMD_FILE_OPEN        = 0x202,
	TZ_FS_MSG_CMD_FILE_OPENAT      = 0x203,
	TZ_FS_MSG_CMD_FILE_UNLINKAT    = 0x204,
	TZ_FS_MSG_CMD_FILE_FCNTL       = 0x205,
	TZ_FS_MSG_CMD_FILE_CREAT       = 0x206,
	TZ_FS_MSG_CMD_FILE_READ        = 0x207,
	TZ_FS_MSG_CMD_FILE_WRITE       = 0x208,
	TZ_FS_MSG_CMD_FILE_CLOSE       = 0x209,
	TZ_FS_MSG_CMD_FILE_LSEEK       = 0x20a,
	TZ_FS_MSG_CMD_FILE_LINK        = 0x20b,
	TZ_FS_MSG_CMD_FILE_UNLINK      = 0x20c,
	TZ_FS_MSG_CMD_FILE_RMDIR       = 0x20d,
	TZ_FS_MSG_CMD_FILE_FSTAT       = 0x20e,
	TZ_FS_MSG_CMD_FILE_LSTAT       = 0x20f,
	TZ_FS_MSG_CMD_FILE_MKDIR       = 0x210,
	TZ_FS_MSG_CMD_FILE_TESTDIR     = 0x211,
	TZ_FS_MSG_CMD_FILE_TELLDIR     = 0x212,
	TZ_FS_MSG_CMD_FILE_REMOVE      = 0x213,
	TZ_FS_MSG_CMD_FILE_CHOWN_CHMOD = 0x214,
	TZ_FS_MSG_CMD_FILE_UNUSED      = 0x215,
	TZ_FS_MSG_CMD_FILE_SYNC        = 0x216,
	TZ_FS_MSG_CMD_FILE_RENAME      = 0x217,
	TZ_FS_MSG_CMD_FILE_PAR_FR_SIZE = 0x218,
	TZ_FS_MSG_CMD_DIR_OPEN         = 0x219,
	TZ_FS_MSG_CMD_DIR_READ         = 0x21a,
	TZ_FS_MSG_CMD_DIR_CLOSE        = 0x21b,
	TZ_FS_MSG_CMD_FILE_GET_ERRNO   = 0x21c,
	TZ_FS_MSG_CMD_FILE_END         = 0x21d,
};

typedef struct __attribute__((packed)) {
	uint64_t st_dev;
	uint8_t  pad0[4];
	uint32_t st_ino_compat;
	uint32_t st_mode;
	uint32_t st_nlink;
	uint32_t st_uid;
	uint32_t st_gid;
	uint64_t st_rdev;
	uint8_t  pad3[4];
	int64_t  st_size;
	uint32_t st_blksize;
	uint64_t st_blocks;
	uint32_t st_atim;
	uint32_t st_atim_nsec;
	uint32_t st_mtim;
	uint32_t st_mtim_nsec;
	uint32_t st_ctim;
	uint32_t st_ctim_nsec;
	uint64_t st_ino;
} tz_stat_t;

typedef struct __attribute__((packed)) {
	uint64_t d_ino;
	int64_t  d_off;
	uint16_t d_reclen;
	uint8_t  d_type;
	char     d_name[TZ_CM_MAX_NAME_LEN];
} tz_dirent_t;

typedef struct __attribute__((packed)) { uint32_t cmd_id; char pathname[TZ_CM_MAX_NAME_LEN]; int32_t flags; } tz_file_open_req_t;
typedef struct __attribute__((packed)) { uint32_t cmd_id; int32_t ret; } tz_file_int_rsp_t;
typedef struct __attribute__((packed)) { uint32_t cmd_id; int32_t dirfd; char pathname[TZ_CM_MAX_NAME_LEN]; int32_t flags; } tz_file_openat_req_t;
typedef struct __attribute__((packed)) { uint32_t cmd_id; int32_t fd; int32_t cmd; } tz_file_fcntl_req_t;
typedef struct __attribute__((packed)) { uint32_t cmd_id; char pathname[TZ_CM_MAX_NAME_LEN]; uint32_t mode; } tz_file_creat_req_t;
typedef struct __attribute__((packed)) { uint32_t cmd_id; int32_t fd; uint32_t count; } tz_file_read_req_t;
typedef struct __attribute__((packed)) { uint32_t cmd_id; uint8_t buf[TZ_CM_MAX_DATA_LEN]; int32_t ret; } tz_file_read_rsp_t;
typedef struct __attribute__((packed)) { uint32_t cmd_id; int32_t fd; uint8_t buf[TZ_CM_MAX_DATA_LEN]; uint32_t count; } tz_file_write_req_t;
typedef struct __attribute__((packed)) { uint32_t cmd_id; int32_t fd; } tz_file_fd_req_t;
typedef struct __attribute__((packed)) { uint32_t cmd_id; int32_t fildes; int32_t offset; int32_t whence; } tz_file_lseek_req_t;
typedef struct __attribute__((packed)) { uint32_t cmd_id; char path1[TZ_CM_MAX_NAME_LEN]; char path2[TZ_CM_MAX_NAME_LEN]; } tz_file_two_path_req_t;
typedef struct __attribute__((packed)) { uint32_t cmd_id; char pathname[TZ_CM_MAX_NAME_LEN]; } tz_file_path_req_t;
typedef struct __attribute__((packed)) { uint32_t cmd_id; tz_stat_t buf; int32_t ret; } tz_file_stat_rsp_t;
typedef struct __attribute__((packed)) { uint32_t cmd_id; uint64_t size; int32_t ret; } tz_file_par_free_rsp_t;
typedef struct __attribute__((packed)) { uint32_t cmd_id; uint64_t pdir; int32_t ret; } tz_dir_open_rsp_t;
typedef struct __attribute__((packed)) { uint32_t cmd_id; uint64_t pdir; } tz_dir_ptr_req_t;
typedef struct __attribute__((packed)) { uint32_t cmd_id; tz_dirent_t pdirent; int32_t ret; } tz_dir_read_rsp_t;

/* ============================================================================
 * GPFS Listener (0x7000) Wire Structs
 * ========================================================================== */

enum {
	/* QSEE FTS commands on GPFS listener 0x7000 (full paths, same struct layout) */
	TZ_GPFS_CMD_FILE_READ      = 0,
	TZ_GPFS_CMD_FILE_WRITE     = 1,
	TZ_GPFS_CMD_FILE_REMOVE    = 2,
	TZ_GPFS_CMD_FILE_RENAME    = 3,
	/* GP SFS commands */
	TZ_GPFS_CMD_DATA_READ      = 4,
	TZ_GPFS_CMD_DATA_WRITE     = 5,
	TZ_GPFS_CMD_DATA_REMOVE    = 6,
	TZ_GPFS_CMD_DATA_RENAME    = 7,
	TZ_GPFS_CMD_PERSIST_READ   = 8,
	TZ_GPFS_CMD_PERSIST_WRITE  = 9,
	TZ_GPFS_CMD_PERSIST_REMOVE = 10,
	TZ_GPFS_CMD_PERSIST_RENAME = 11,
	TZ_GPFS_CMD_VERSION        = 12,
};

typedef struct __attribute__((packed)) { uint32_t cmd_id; char pathname[TZ_CM_MAX_NAME_LEN]; int32_t offset; uint32_t count; } tz_gpfile_read_req_t;
typedef struct __attribute__((packed)) { uint32_t cmd_id; int32_t err; uint32_t num_bytes_read; uint8_t buf[TZ_GPFS_FILE_SIZE]; } tz_gpfile_read_rsp_t;
typedef struct __attribute__((packed)) { uint32_t cmd_id; char pathname[TZ_CM_MAX_NAME_LEN]; int32_t offset; uint32_t count; uint32_t backup; uint8_t buf[TZ_GPFS_FILE_SIZE]; } tz_gpfile_write_req_t;
typedef struct __attribute__((packed)) { uint32_t cmd_id; int32_t err; uint32_t num_bytes_written; } tz_gpfile_write_rsp_t;
typedef struct __attribute__((packed)) { uint32_t cmd_id; char pathname[TZ_CM_MAX_NAME_LEN]; } tz_gpfile_remove_req_t;
typedef struct __attribute__((packed)) { uint32_t cmd_id; int32_t err; } tz_gpfile_err_rsp_t;
typedef struct __attribute__((packed)) { uint32_t cmd_id; char from[TZ_CM_MAX_NAME_LEN]; char to[TZ_CM_MAX_NAME_LEN]; } tz_gpfile_rename_req_t;
typedef struct __attribute__((packed)) { uint32_t cmd_id; uint32_t version; int32_t err; } tz_gpfile_ver_rsp_t;

_Static_assert(sizeof(tz_gpfile_write_req_t) == GPFS_SERVICE_BUF_LEN,
	       "tz_gpfile_write_req_t must match GPFS_SERVICE_BUF_LEN");
_Static_assert(sizeof(tz_gpfile_read_rsp_t) <= GPFS_SERVICE_BUF_LEN,
	       "tz_gpfile_read_rsp_t must fit inside GPFS_SERVICE_BUF_LEN");

/* ============================================================================
 * Time Listener (0x0b) Wire Structs
 * ========================================================================== */

enum {
	TZ_TIME_CMD_GET_UTC_SEC  = 0x302,
	TZ_TIME_CMD_GET_SYSTIME  = 0x303,
	TZ_TIME_CMD_GET_TIME_MS  = 0x304,
	TZ_TIME_CMD_GET_HLOS_UTC = 0x305,
	TZ_TIME_CMD_END          = 0x306,
};

typedef struct __attribute__((packed)) { uint32_t tv_sec; uint32_t tv_nsec; } tz_time_spec_t;
typedef struct __attribute__((packed)) { int32_t tm_sec, tm_min, tm_hour, tm_mday, tm_mon, tm_year, tm_wday, tm_yday, tm_isdst; } tz_time_t;
typedef struct __attribute__((packed)) { uint32_t cmd_id; tz_time_spec_t ts; int32_t ret; } tz_time_utc_rsp_t;
typedef struct __attribute__((packed)) { uint32_t cmd_id; tz_time_t tm; int32_t ret; } tz_time_sys_rsp_t;
typedef struct __attribute__((packed)) { uint32_t cmd_id; uint64_t ret; } tz_time_ms_rsp_t;

/* ============================================================================
 * RPMB Listener (0x2000) Wire Structs (UFS BSG)
 * ========================================================================== */

enum {
	TZ_CM_CMD_RPMB_INIT      = 0x101,
	TZ_CM_CMD_RPMB_READ      = 0x102,
	TZ_CM_CMD_RPMB_WRITE     = 0x103,
	TZ_CM_CMD_RPMB_PARTITION = 0x104,
};

#define RPMB_BLK_SIZE       512U
#define RPMB_UFS_DEV_TYPE   9U /* UFS_RPMB = 9 (per minkipc rpmb.h) */
#define UPIU_RPMB_LUN       0xC4U

typedef struct __attribute__((packed)) { uint32_t cmd_id; uint32_t version; } tz_rpmb_init_req_t;
typedef struct __attribute__((packed)) { uint32_t cmd_id; uint32_t version; int32_t status; uint32_t num_sectors; uint32_t rel_wr_count; } tz_rpmb_init_rsp_v1_t;
typedef struct __attribute__((packed)) { uint32_t cmd_id; uint32_t version; int32_t status; uint32_t num_sectors; uint32_t rel_wr_count; uint32_t dev_type; uint32_t rsv[4]; } tz_rpmb_init_rsp_v2_t;
typedef struct __attribute__((packed)) { uint32_t cmd_id; uint32_t num_sectors; uint32_t req_buff_len; uint32_t req_buff_offset; uint32_t version; uint32_t rel_wr_count; } tz_rpmb_rw_req_t;
typedef struct __attribute__((packed)) { uint32_t cmd_id; int32_t status; uint32_t res_buff_len; uint32_t res_buff_offset; uint32_t version; } tz_rpmb_rw_rsp_t;
typedef struct __attribute__((packed)) { uint32_t cmd_id; uint32_t version; uint32_t dev_id; } tz_rpmb_part_req_t;
typedef struct __attribute__((packed)) { uint32_t cmd_id; int32_t status; uint32_t num_partitions; uint32_t rsp_buff_offset; } tz_rpmb_part_rsp_t;

/* ============================================================================
 * Per-Listener Instance & State
 * ========================================================================== */

typedef int (*listener_dispatch_fn)(qtee_ctx_t *q, void *svc_ctx, void *buf, size_t buf_len);

typedef struct {
	qtee_ctx_t          *q;
	uint32_t             service_id;
	const char          *name;
	qtee_shm_t           shm;
	uint64_t             cb_id;
	listener_dispatch_fn dispatch;
	void                *svc_ctx;
	pthread_mutex_t      busy_lock;
	pthread_cond_t       busy_cond;
	bool                 busy;
	bool                 registered;
} qtee_listener_inst_t;

#define FS_MAX_TRACKED_FDS   64
#define FS_MAX_TRACKED_DIRS  32

typedef struct {
	int             last_errno;
	int             open_fds[FS_MAX_TRACKED_FDS];
	bool            open_fd_is_cal[FS_MAX_TRACKED_FDS];
	DIR            *open_dirs[FS_MAX_TRACKED_DIRS];
	pthread_mutex_t lock;
} fs_svc_ctx_t;

typedef struct {
	pthread_mutex_t lock;
	uint64_t        tmp_seq;
} gpfs_svc_ctx_t;

typedef struct {
	bool            initialized;
	char            ufs_bsg_path[128];
	char            rpmb_bsg_path[128];
	uint32_t        num_sectors;
	uint32_t        rel_wr_count;
	pthread_mutex_t lock;
} rpmb_svc_ctx_t;

struct qtee_listener_state {
	qtee_listener_inst_t fs;
	qtee_listener_inst_t gpfs;
	qtee_listener_inst_t time;
	qtee_listener_inst_t rpmb;
	fs_svc_ctx_t         fs_ctx;
	gpfs_svc_ctx_t       gpfs_ctx;
	rpmb_svc_ctx_t       rpmb_ctx;
};

/* ============================================================================
 * Path Remapping & Safe Directory Helpers
 * ========================================================================== */

static int mkdir_p(const char *path, mode_t mode)
{
	char tmp[PATH_MAX];
	size_t len;

	if (!path || !path[0])
		return -EINVAL;
	len = strlen(path);
	if (len >= sizeof(tmp))
		return -ENAMETOOLONG;

	memcpy(tmp, path, len + 1);
	while (len > 1 && tmp[len - 1] == '/')
		tmp[--len] = '\0';

	for (char *p = tmp + 1; *p; p++) {
		if (*p == '/') {
			*p = '\0';
			if (mkdir(tmp, mode) != 0 && errno != EEXIST)
				return -errno;
			*p = '/';
		}
	}
	if (mkdir(tmp, mode) != 0 && errno != EEXIST)
		return -errno;
	return 0;
}

static int ensure_parent_dir(const char *filepath)
{
	char copy[PATH_MAX];
	size_t len = strlen(filepath);
	if (len >= sizeof(copy))
		return -ENAMETOOLONG;
	memcpy(copy, filepath, len + 1);
	char *slash = strrchr(copy, '/');
	if (!slash || slash == copy)
		return 0;
	*slash = '\0';
	return mkdir_p(copy, 0700);
}

/*
 * Remap Android/QTEE hardcoded storage paths into q->storage_dir:
 *   /data/vendor_de/0/fpdata/... -> <storage_dir>/...
 *   /data/vendor_de/<N>/fpdata/... -> <storage_dir>/user_<N>/...
 *   /data/vendor/... -> <storage_dir>/vendor/...
 *   /data/misc/qsee/... -> <storage_dir>/qsee/...
 *   /persist/data/... -> <storage_dir>/persist/...
 * Paths already inside storage_dir pass through directly.
 */
static int map_qtee_path(const qtee_ctx_t *q, const char *in, char *out, size_t out_sz)
{
	const char *sub = NULL;
	const char *sub_prefix = NULL;
	char clean[PATH_MAX];

	if (!in || !in[0])
		return -EINVAL;

	/* Reject any '..' traversal */
	if (strstr(in, "..") != NULL)
		return -EACCES;

	size_t sdir_len = strlen(q->storage_dir);
	if (strncmp(in, q->storage_dir, sdir_len) == 0 &&
	    (in[sdir_len] == '/' || in[sdir_len] == '\0')) {
		if (snprintf(out, out_sz, "%s", in) >= (int)out_sz)
			return -ENAMETOOLONG;
		return 0;
	}

	if (strncmp(in, "/data/vendor_de/0/fpdata/", 25) == 0) {
		sub = in + 25;
	} else if (strcmp(in, "/data/vendor_de/0/fpdata") == 0) {
		sub = "";
	} else if (strncmp(in, "/data/vendor_de/", 16) == 0) {
		sub_prefix = "vendor_de";
		sub = in + 16;
	} else if (strncmp(in, "/data/vendor/", 13) == 0) {
		sub_prefix = "vendor";
		sub = in + 13;
	} else if (strncmp(in, "/data/misc/qsee/", 16) == 0) {
		sub_prefix = "qsee";
		sub = in + 16;
	} else if (strncmp(in, "/persist/data/", 14) == 0) {
		sub_prefix = "persist";
		sub = in + 14;
	} else if (in[0] == '/') {
		/* Map any other Android /data/... path safely inside storage_dir/misc */
		sub_prefix = "misc";
		sub = in + 1;
	} else {
		sub = in;
	}

	while (*sub == '/')
		sub++;

	int n;
	if (sub_prefix && sub[0])
		n = snprintf(clean, sizeof(clean), "%s/%s/%s", q->storage_dir, sub_prefix, sub);
	else if (sub_prefix)
		n = snprintf(clean, sizeof(clean), "%s/%s", q->storage_dir, sub_prefix);
	else if (sub[0])
		n = snprintf(clean, sizeof(clean), "%s/%s", q->storage_dir, sub);
	else
		n = snprintf(clean, sizeof(clean), "%s", q->storage_dir);

	if (n < 0 || (size_t)n >= sizeof(clean) || (size_t)n >= out_sz)
		return -ENAMETOOLONG;

	memcpy(out, clean, (size_t)n + 1);
	return 0;
}

static void fill_tz_stat(tz_stat_t *dst, const struct stat *st)
{
	memset(dst, 0, sizeof(*dst));
	dst->st_dev       = (uint64_t)st->st_dev;
	dst->st_mode      = (uint32_t)st->st_mode;
	dst->st_nlink     = (uint32_t)st->st_nlink;
	dst->st_uid       = (uint32_t)st->st_uid;
	dst->st_gid       = (uint32_t)st->st_gid;
	dst->st_rdev      = (uint64_t)st->st_rdev;
	dst->st_size      = (int64_t)st->st_size;
	dst->st_blksize   = (uint32_t)st->st_blksize;
	dst->st_blocks    = (uint64_t)st->st_blocks;
	dst->st_atim      = (uint32_t)st->st_atim.tv_sec;
	dst->st_atim_nsec = (uint32_t)st->st_atim.tv_nsec;
	dst->st_mtim      = (uint32_t)st->st_mtim.tv_sec;
	dst->st_mtim_nsec = (uint32_t)st->st_mtim.tv_nsec;
	dst->st_ctim      = (uint32_t)st->st_ctim.tv_sec;
	dst->st_ctim_nsec = (uint32_t)st->st_ctim.tv_nsec;
	dst->st_ino       = (uint64_t)st->st_ino;
}

/* ============================================================================
 * 1. FS Listener Dispatch (0x000a)
 * ========================================================================== */

static bool path_is_calibration_file(const char *path)
{
	if (!path)
		return false;
	const char *base = strrchr(path, '/');
	base = base ? (base + 1) : path;
	return strcmp(base, "gf_calibration.so") == 0;
}

static void fs_ctx_init(fs_svc_ctx_t *fctx)
{
	fctx->last_errno = 0;
	for (size_t i = 0; i < FS_MAX_TRACKED_FDS; i++) {
		fctx->open_fds[i] = -1;
		fctx->open_fd_is_cal[i] = false;
	}
	for (size_t i = 0; i < FS_MAX_TRACKED_DIRS; i++)
		fctx->open_dirs[i] = NULL;
	pthread_mutex_init(&fctx->lock, NULL);
}

static void fs_ctx_destroy(fs_svc_ctx_t *fctx)
{
	for (size_t i = 0; i < FS_MAX_TRACKED_FDS; i++) {
		if (fctx->open_fds[i] >= 0) {
			close(fctx->open_fds[i]);
			fctx->open_fds[i] = -1;
			fctx->open_fd_is_cal[i] = false;
		}
	}
	for (size_t i = 0; i < FS_MAX_TRACKED_DIRS; i++) {
		if (fctx->open_dirs[i]) {
			closedir(fctx->open_dirs[i]);
			fctx->open_dirs[i] = NULL;
		}
	}
	pthread_mutex_destroy(&fctx->lock);
}

static bool fs_track_fd(fs_svc_ctx_t *fctx, int fd, bool is_cal)
{
	for (size_t i = 0; i < FS_MAX_TRACKED_FDS; i++) {
		if (fctx->open_fds[i] < 0) {
			fctx->open_fds[i] = fd;
			fctx->open_fd_is_cal[i] = is_cal;
			return true;
		}
	}
	return false;
}

static bool fs_is_tracked_fd(const fs_svc_ctx_t *fctx, int fd)
{
	if (fd < 0)
		return false;
	for (size_t i = 0; i < FS_MAX_TRACKED_FDS; i++) {
		if (fctx->open_fds[i] == fd)
			return true;
	}
	return false;
}

static bool fs_is_cal_fd(const fs_svc_ctx_t *fctx, int fd)
{
	if (fd < 0)
		return false;
	for (size_t i = 0; i < FS_MAX_TRACKED_FDS; i++) {
		if (fctx->open_fds[i] == fd)
			return fctx->open_fd_is_cal[i];
	}
	return false;
}

static bool fs_untrack_fd(fs_svc_ctx_t *fctx, int fd)
{
	if (fd < 0)
		return false;
	for (size_t i = 0; i < FS_MAX_TRACKED_FDS; i++) {
		if (fctx->open_fds[i] == fd) {
			fctx->open_fds[i] = -1;
			fctx->open_fd_is_cal[i] = false;
			return true;
		}
	}
	return false;
}

static uint64_t fs_track_dir(fs_svc_ctx_t *fctx, DIR *d)
{
	for (size_t i = 0; i < FS_MAX_TRACKED_DIRS; i++) {
		if (!fctx->open_dirs[i]) {
			fctx->open_dirs[i] = d;
			return (uint64_t)(i + 1);
		}
	}
	return 0;
}

static DIR *fs_lookup_dir(const fs_svc_ctx_t *fctx, uint64_t handle)
{
	if (handle == 0 || handle > FS_MAX_TRACKED_DIRS)
		return NULL;
	return fctx->open_dirs[handle - 1];
}

static DIR *fs_take_dir(fs_svc_ctx_t *fctx, uint64_t handle)
{
	if (handle == 0 || handle > FS_MAX_TRACKED_DIRS)
		return NULL;
	DIR *d = fctx->open_dirs[handle - 1];
	fctx->open_dirs[handle - 1] = NULL;
	return d;
}

static int sanitize_open_flags(int32_t raw_flags)
{
	const int allowed = O_ACCMODE | O_CREAT | O_EXCL | O_TRUNC |
			    O_APPEND | O_SYNC | O_DSYNC;
	return (raw_flags & allowed) | O_CLOEXEC | O_NOFOLLOW;
}

static int fs_dispatch(qtee_ctx_t *q, void *svc_ctx, void *buf, size_t buf_len)
{
	fs_svc_ctx_t *fctx = (fs_svc_ctx_t *)svc_ctx;
	char path1[PATH_MAX], path2[PATH_MAX];
	uint32_t cmd_id;

	if (buf_len < TZ_MAX_BUF_LEN)
		return -1;

	atomic_fetch_add(&q->fs_calls, 1);
	memcpy(&cmd_id, buf, sizeof(cmd_id));

	pthread_mutex_lock(&fctx->lock);

	switch (cmd_id) {
	case TZ_FS_MSG_CMD_FILE_OPEN: {
		tz_file_open_req_t req;
		tz_file_int_rsp_t *rsp = (tz_file_int_rsp_t *)buf;
		memcpy(&req, buf, sizeof(req));
		req.pathname[TZ_CM_MAX_NAME_LEN - 1] = '\0';
		int mret = map_qtee_path(q, req.pathname, path1, sizeof(path1));
		if (mret < 0) {
			fctx->last_errno = -mret;
			rsp->ret = -1;
		} else {
			int oflags = sanitize_open_flags(req.flags);
			if (oflags & O_CREAT)
				ensure_parent_dir(path1);
			int fd = open(path1, oflags, 0600);
			if (fd < 0) {
				fctx->last_errno = errno;
				rsp->ret = -1;
			} else if (!fs_track_fd(fctx, fd, path_is_calibration_file(path1))) {
				close(fd);
				fctx->last_errno = EMFILE;
				rsp->ret = -1;
			} else {
				rsp->ret = fd;
			}
		}
		rsp->cmd_id = cmd_id;
		QTEE_LOG_DBG(q, "FS open('%s' -> '%s', 0x%x) = %d (errno=%d)",
			     req.pathname, mret == 0 ? path1 : "ERR", req.flags,
			     rsp->ret, rsp->ret < 0 ? fctx->last_errno : 0);
		break;
	}
	case TZ_FS_MSG_CMD_FILE_OPENAT: {
		tz_file_openat_req_t req;
		tz_file_int_rsp_t *rsp = (tz_file_int_rsp_t *)buf;
		memcpy(&req, buf, sizeof(req));
		req.pathname[TZ_CM_MAX_NAME_LEN - 1] = '\0';
		int mret = map_qtee_path(q, req.pathname, path1, sizeof(path1));
		if (mret < 0) {
			fctx->last_errno = -mret;
			rsp->ret = -1;
		} else {
			int oflags = sanitize_open_flags(req.flags);
			if (oflags & O_CREAT)
				ensure_parent_dir(path1);
			int fd = open(path1, oflags, 0600);
			if (fd < 0) {
				fctx->last_errno = errno;
				rsp->ret = -1;
			} else if (!fs_track_fd(fctx, fd, path_is_calibration_file(path1))) {
				close(fd);
				fctx->last_errno = EMFILE;
				rsp->ret = -1;
			} else {
				rsp->ret = fd;
			}
		}
		rsp->cmd_id = cmd_id;
		break;
	}
	case TZ_FS_MSG_CMD_FILE_UNLINKAT: {
		tz_file_openat_req_t req;
		tz_file_int_rsp_t *rsp = (tz_file_int_rsp_t *)buf;
		memcpy(&req, buf, sizeof(req));
		req.pathname[TZ_CM_MAX_NAME_LEN - 1] = '\0';
		int mret = map_qtee_path(q, req.pathname, path1, sizeof(path1));
		if (mret < 0) {
			fctx->last_errno = -mret;
			rsp->ret = -1;
		} else {
			rsp->ret = unlinkat(AT_FDCWD, path1, req.flags & AT_REMOVEDIR);
			if (rsp->ret < 0)
				fctx->last_errno = errno;
		}
		rsp->cmd_id = cmd_id;
		break;
	}
	case TZ_FS_MSG_CMD_FILE_FCNTL: {
		tz_file_fcntl_req_t req;
		tz_file_int_rsp_t *rsp = (tz_file_int_rsp_t *)buf;
		memcpy(&req, buf, sizeof(req));
		if (!fs_is_tracked_fd(fctx, req.fd)) {
			fctx->last_errno = EBADF;
			rsp->ret = -1;
		} else {
			rsp->ret = fcntl(req.fd, req.cmd);
			if (rsp->ret < 0)
				fctx->last_errno = errno;
		}
		rsp->cmd_id = cmd_id;
		break;
	}
	case TZ_FS_MSG_CMD_FILE_CREAT: {
		tz_file_creat_req_t req;
		tz_file_int_rsp_t *rsp = (tz_file_int_rsp_t *)buf;
		memcpy(&req, buf, sizeof(req));
		req.pathname[TZ_CM_MAX_NAME_LEN - 1] = '\0';
		int mret = map_qtee_path(q, req.pathname, path1, sizeof(path1));
		if (mret < 0) {
			fctx->last_errno = -mret;
			rsp->ret = -1;
		} else {
			ensure_parent_dir(path1);
			int fd = open(path1, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC | O_NOFOLLOW, 0600);
			if (fd < 0) {
				fctx->last_errno = errno;
				rsp->ret = -1;
			} else if (!fs_track_fd(fctx, fd, path_is_calibration_file(path1))) {
				close(fd);
				fctx->last_errno = EMFILE;
				rsp->ret = -1;
			} else {
				rsp->ret = fd;
			}
		}
		rsp->cmd_id = cmd_id;
		break;
	}
	case TZ_FS_MSG_CMD_FILE_READ: {
		tz_file_read_req_t req;
		tz_file_read_rsp_t *rsp = (tz_file_read_rsp_t *)buf;
		memcpy(&req, buf, sizeof(req));
		if (!fs_is_tracked_fd(fctx, req.fd)) {
			fctx->last_errno = EBADF;
			rsp->ret = -1;
		} else {
			size_t cnt = req.count > TZ_CM_MAX_DATA_LEN ? TZ_CM_MAX_DATA_LEN : req.count;
			ssize_t r = read(req.fd, rsp->buf, cnt);
			if (r < 0)
				fctx->last_errno = errno;
			rsp->ret = (int32_t)r;
		}
		rsp->cmd_id = cmd_id;
		break;
	}
	case TZ_FS_MSG_CMD_FILE_WRITE: {
		tz_file_write_req_t *req = (tz_file_write_req_t *)buf;
		tz_file_int_rsp_t *rsp = (tz_file_int_rsp_t *)buf;
		int fd = req->fd;
		if (!fs_is_tracked_fd(fctx, fd)) {
			fctx->last_errno = EBADF;
			rsp->ret = -1;
		} else {
			size_t cnt = req->count > TZ_CM_MAX_DATA_LEN ? TZ_CM_MAX_DATA_LEN : req->count;
			ssize_t w = write(fd, req->buf, cnt);
			if (w < 0)
				fctx->last_errno = errno;
			else if (w > 0 && fs_is_cal_fd(fctx, fd))
				atomic_fetch_add(&q->cal_save_count, 1);
			rsp->ret = (int32_t)w;
		}
		rsp->cmd_id = cmd_id;
		break;
	}
	case TZ_FS_MSG_CMD_FILE_CLOSE: {
		tz_file_fd_req_t req;
		tz_file_int_rsp_t *rsp = (tz_file_int_rsp_t *)buf;
		memcpy(&req, buf, sizeof(req));
		if (!fs_untrack_fd(fctx, req.fd)) {
			fctx->last_errno = EBADF;
			rsp->ret = -1;
		} else {
			rsp->ret = close(req.fd);
			if (rsp->ret < 0)
				fctx->last_errno = errno;
		}
		rsp->cmd_id = cmd_id;
		break;
	}
	case TZ_FS_MSG_CMD_FILE_LSEEK: {
		tz_file_lseek_req_t req;
		tz_file_int_rsp_t *rsp = (tz_file_int_rsp_t *)buf;
		memcpy(&req, buf, sizeof(req));
		if (!fs_is_tracked_fd(fctx, req.fildes)) {
			fctx->last_errno = EBADF;
			rsp->ret = -1;
		} else {
			off_t pos = lseek(req.fildes, (off_t)req.offset, req.whence);
			if (pos < 0)
				fctx->last_errno = errno;
			rsp->ret = (int32_t)pos;
		}
		rsp->cmd_id = cmd_id;
		break;
	}
	case TZ_FS_MSG_CMD_FILE_LINK: {
		tz_file_two_path_req_t req;
		tz_file_int_rsp_t *rsp = (tz_file_int_rsp_t *)buf;
		memcpy(&req, buf, sizeof(req));
		req.path1[TZ_CM_MAX_NAME_LEN - 1] = '\0';
		req.path2[TZ_CM_MAX_NAME_LEN - 1] = '\0';
		if (map_qtee_path(q, req.path1, path1, sizeof(path1)) < 0 ||
		    map_qtee_path(q, req.path2, path2, sizeof(path2)) < 0) {
			fctx->last_errno = EINVAL;
			rsp->ret = -1;
		} else {
			rsp->ret = link(path1, path2);
			if (rsp->ret < 0)
				fctx->last_errno = errno;
		}
		rsp->cmd_id = cmd_id;
		break;
	}
	case TZ_FS_MSG_CMD_FILE_UNLINK:
	case TZ_FS_MSG_CMD_FILE_REMOVE: {
		tz_file_path_req_t req;
		tz_file_int_rsp_t *rsp = (tz_file_int_rsp_t *)buf;
		memcpy(&req, buf, sizeof(req));
		req.pathname[TZ_CM_MAX_NAME_LEN - 1] = '\0';
		int mret = map_qtee_path(q, req.pathname, path1, sizeof(path1));
		if (mret < 0) {
			fctx->last_errno = -mret;
			rsp->ret = -1;
		} else {
			rsp->ret = (cmd_id == TZ_FS_MSG_CMD_FILE_REMOVE) ? remove(path1) : unlink(path1);
			if (rsp->ret < 0)
				fctx->last_errno = errno;
		}
		rsp->cmd_id = cmd_id;
		QTEE_LOG_DBG(q, "FS remove/unlink('%s' -> '%s') = %d",
			     req.pathname, mret == 0 ? path1 : "ERR", rsp->ret);
		break;
	}
	case TZ_FS_MSG_CMD_FILE_RMDIR: {
		tz_file_path_req_t req;
		tz_file_int_rsp_t *rsp = (tz_file_int_rsp_t *)buf;
		memcpy(&req, buf, sizeof(req));
		req.pathname[TZ_CM_MAX_NAME_LEN - 1] = '\0';
		int mret = map_qtee_path(q, req.pathname, path1, sizeof(path1));
		if (mret < 0) {
			fctx->last_errno = -mret;
			rsp->ret = -1;
		} else {
			rsp->ret = rmdir(path1);
			if (rsp->ret < 0)
				fctx->last_errno = errno;
		}
		rsp->cmd_id = cmd_id;
		break;
	}
	case TZ_FS_MSG_CMD_FILE_FSTAT: {
		tz_file_fd_req_t req;
		tz_file_stat_rsp_t *rsp = (tz_file_stat_rsp_t *)buf;
		struct stat st;
		memcpy(&req, buf, sizeof(req));
		if (!fs_is_tracked_fd(fctx, req.fd)) {
			fctx->last_errno = EBADF;
			rsp->ret = -1;
		} else if (fstat(req.fd, &st) < 0) {
			fctx->last_errno = errno;
			rsp->ret = -1;
		} else {
			fill_tz_stat(&rsp->buf, &st);
			rsp->ret = 0;
		}
		rsp->cmd_id = cmd_id;
		break;
	}
	case TZ_FS_MSG_CMD_FILE_LSTAT: {
		tz_file_path_req_t req;
		tz_file_stat_rsp_t *rsp = (tz_file_stat_rsp_t *)buf;
		struct stat st;
		memcpy(&req, buf, sizeof(req));
		req.pathname[TZ_CM_MAX_NAME_LEN - 1] = '\0';
		int mret = map_qtee_path(q, req.pathname, path1, sizeof(path1));
		if (mret < 0) {
			fctx->last_errno = -mret;
			rsp->ret = -1;
		} else if (lstat(path1, &st) < 0) {
			fctx->last_errno = errno;
			rsp->ret = -1;
		} else {
			fill_tz_stat(&rsp->buf, &st);
			rsp->ret = 0;
		}
		rsp->cmd_id = cmd_id;
		break;
	}
	case TZ_FS_MSG_CMD_FILE_MKDIR: {
		tz_file_creat_req_t req;
		tz_file_int_rsp_t *rsp = (tz_file_int_rsp_t *)buf;
		memcpy(&req, buf, sizeof(req));
		req.pathname[TZ_CM_MAX_NAME_LEN - 1] = '\0';
		int mret = map_qtee_path(q, req.pathname, path1, sizeof(path1));
		if (mret < 0) {
			fctx->last_errno = -mret;
			rsp->ret = -1;
		} else {
			int r = mkdir_p(path1, 0700);
			if (r < 0) {
				fctx->last_errno = -r;
				rsp->ret = -1;
			} else {
				rsp->ret = 0;
			}
		}
		rsp->cmd_id = cmd_id;
		QTEE_LOG_DBG(q, "FS mkdir('%s' -> '%s') = %d",
			     req.pathname, mret == 0 ? path1 : "ERR", rsp->ret);
		break;
	}
	case TZ_FS_MSG_CMD_FILE_TESTDIR: {
		tz_file_path_req_t req;
		tz_file_int_rsp_t *rsp = (tz_file_int_rsp_t *)buf;
		memcpy(&req, buf, sizeof(req));
		req.pathname[TZ_CM_MAX_NAME_LEN - 1] = '\0';
		int mret = map_qtee_path(q, req.pathname, path1, sizeof(path1));
		if (mret < 0) {
			fctx->last_errno = -mret;
			rsp->ret = -1;
		} else {
			DIR *d = opendir(path1);
			if (d) {
				closedir(d);
				rsp->ret = 0;
			} else {
				fctx->last_errno = errno;
				rsp->ret = -1;
			}
		}
		rsp->cmd_id = cmd_id;
		break;
	}
	case TZ_FS_MSG_CMD_FILE_SYNC: {
		tz_file_fd_req_t req;
		tz_file_int_rsp_t *rsp = (tz_file_int_rsp_t *)buf;
		memcpy(&req, buf, sizeof(req));
		if (!fs_is_tracked_fd(fctx, req.fd)) {
			fctx->last_errno = EBADF;
			rsp->ret = -1;
		} else {
			rsp->ret = fsync(req.fd);
			if (rsp->ret < 0)
				fctx->last_errno = errno;
		}
		rsp->cmd_id = cmd_id;
		break;
	}
	case TZ_FS_MSG_CMD_FILE_RENAME: {
		tz_file_two_path_req_t req;
		tz_file_int_rsp_t *rsp = (tz_file_int_rsp_t *)buf;
		memcpy(&req, buf, sizeof(req));
		req.path1[TZ_CM_MAX_NAME_LEN - 1] = '\0';
		req.path2[TZ_CM_MAX_NAME_LEN - 1] = '\0';
		if (map_qtee_path(q, req.path1, path1, sizeof(path1)) < 0 ||
		    map_qtee_path(q, req.path2, path2, sizeof(path2)) < 0) {
			fctx->last_errno = EINVAL;
			rsp->ret = -1;
		} else {
			ensure_parent_dir(path2);
			rsp->ret = rename(path1, path2);
			if (rsp->ret < 0)
				fctx->last_errno = errno;
			else if (path_is_calibration_file(path2))
				atomic_fetch_add(&q->cal_save_count, 1);
		}
		rsp->cmd_id = cmd_id;
		break;
	}
	case TZ_FS_MSG_CMD_FILE_PAR_FR_SIZE: {
		tz_file_par_free_rsp_t *rsp = (tz_file_par_free_rsp_t *)buf;
		struct statfs sfs;
		if (statfs(q->storage_dir, &sfs) == 0) {
			rsp->size = (uint64_t)sfs.f_bavail * (uint64_t)sfs.f_bsize;
			rsp->ret = 0;
		} else {
			fctx->last_errno = errno;
			rsp->size = 0;
			rsp->ret = -1;
		}
		rsp->cmd_id = cmd_id;
		break;
	}
	case TZ_FS_MSG_CMD_DIR_OPEN: {
		tz_file_path_req_t req;
		tz_dir_open_rsp_t *rsp = (tz_dir_open_rsp_t *)buf;
		memcpy(&req, buf, sizeof(req));
		req.pathname[TZ_CM_MAX_NAME_LEN - 1] = '\0';
		int mret = map_qtee_path(q, req.pathname, path1, sizeof(path1));
		rsp->pdir = 0;
		if (mret < 0) {
			fctx->last_errno = -mret;
			rsp->ret = -2;
		} else {
			DIR *d = opendir(path1);
			if (!d) {
				fctx->last_errno = errno;
				rsp->ret = -3;
			} else {
				uint64_t h = fs_track_dir(fctx, d);
				if (!h) {
					closedir(d);
					fctx->last_errno = EMFILE;
					rsp->ret = -3;
				} else {
					rsp->pdir = h;
					rsp->ret = 0;
				}
			}
		}
		rsp->cmd_id = cmd_id;
		break;
	}
	case TZ_FS_MSG_CMD_DIR_READ: {
		tz_dir_ptr_req_t req;
		tz_dir_read_rsp_t *rsp = (tz_dir_read_rsp_t *)buf;
		memcpy(&req, buf, sizeof(req));
		DIR *d = fs_lookup_dir(fctx, req.pdir);
		memset(&rsp->pdirent, 0, sizeof(rsp->pdirent));
		if (!d) {
			fctx->last_errno = EBADF;
			rsp->ret = -2;
		} else {
			struct dirent *de = readdir(d);
			rsp->ret = 0;
			if (de) {
				rsp->pdirent.d_ino = (uint64_t)de->d_ino;
				rsp->pdirent.d_off = (int64_t)de->d_off;
				rsp->pdirent.d_reclen = de->d_reclen;
				rsp->pdirent.d_type = de->d_type;
				snprintf(rsp->pdirent.d_name, sizeof(rsp->pdirent.d_name), "%s", de->d_name);
			}
		}
		rsp->cmd_id = cmd_id;
		break;
	}
	case TZ_FS_MSG_CMD_DIR_CLOSE: {
		tz_dir_ptr_req_t req;
		tz_file_int_rsp_t *rsp = (tz_file_int_rsp_t *)buf;
		memcpy(&req, buf, sizeof(req));
		DIR *d = fs_take_dir(fctx, req.pdir);
		if (!d) {
			fctx->last_errno = EBADF;
			rsp->ret = -2;
		} else {
			rsp->ret = closedir(d);
			if (rsp->ret < 0)
				fctx->last_errno = errno;
		}
		rsp->cmd_id = cmd_id;
		break;
	}
	case TZ_FS_MSG_CMD_FILE_GET_ERRNO: {
		tz_file_int_rsp_t *rsp = (tz_file_int_rsp_t *)buf;
		rsp->cmd_id = cmd_id;
		rsp->ret = fctx->last_errno;
		break;
	}
	case TZ_FS_MSG_CMD_FILE_CHOWN_CHMOD:
	case TZ_FS_MSG_CMD_FILE_END: {
		tz_file_int_rsp_t *rsp = (tz_file_int_rsp_t *)buf;
		rsp->cmd_id = cmd_id;
		rsp->ret = 0;
		break;
	}
	default: {
		tz_file_int_rsp_t *rsp = (tz_file_int_rsp_t *)buf;
		QTEE_LOG_DBG(q, "FS unsupported cmd 0x%x", cmd_id);
		rsp->cmd_id = cmd_id;
		rsp->ret = -1;
		break;
	}
	}

	pthread_mutex_unlock(&fctx->lock);
	return 0;
}

/* ============================================================================
 * 2. GPFS Listener Dispatch (0x7000)
 * ========================================================================== */

static int map_gpfs_path(const qtee_ctx_t *q, bool is_persist, const char *rel,
			 char *out, size_t out_sz)
{
	if (!rel || !rel[0] || strstr(rel, "..") != NULL)
		return -EINVAL;
	while (*rel == '/')
		rel++;
	int n = snprintf(out, out_sz, "%s/%s/%s", q->storage_dir,
			 is_persist ? "gpfs_persist" : "gpfs_data", rel);
	if (n < 0 || (size_t)n >= out_sz)
		return -ENAMETOOLONG;
	return 0;
}

static void fsync_parent_dir(const char *filepath)
{
	char copy[PATH_MAX];
	size_t len = strlen(filepath);
	if (len >= sizeof(copy))
		return;
	memcpy(copy, filepath, len + 1);
	char *slash = strrchr(copy, '/');
	if (!slash || slash == copy)
		return;
	*slash = '\0';
	int dfd = open(copy, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
	if (dfd >= 0) {
		(void)fsync(dfd);
		close(dfd);
	}
}

static void gpfs_backup_existing(const char *path, gpfs_svc_ctx_t *gctx)
{
	char bak[PATH_MAX], tmp[PATH_MAX];
	int in = open(path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
	if (in < 0)
		return;

	struct stat st;
	if (fstat(in, &st) < 0 || !S_ISREG(st.st_mode)) {
		close(in);
		return;
	}

	if (snprintf(bak, sizeof(bak), "%s.bak", path) >= (int)sizeof(bak) ||
	    snprintf(tmp, sizeof(tmp), "%s.bak.tmp.%ld.%llu", path,
		     (long)getpid(), (unsigned long long)++gctx->tmp_seq) >= (int)sizeof(tmp)) {
		close(in);
		return;
	}

	int out = open(tmp, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC | O_NOFOLLOW, 0600);
	if (out < 0) {
		close(in);
		return;
	}

	uint8_t io_buf[8192];
	bool ok = true;
	for (;;) {
		ssize_t r = read(in, io_buf, sizeof(io_buf));
		if (r == 0)
			break;
		if (r < 0) {
			if (errno == EINTR)
				continue;
			ok = false;
			break;
		}
		size_t off = 0;
		while (off < (size_t)r) {
			ssize_t w = write(out, io_buf + off, (size_t)r - off);
			if (w < 0) {
				if (errno == EINTR)
					continue;
				ok = false;
				break;
			}
			if (w == 0) {
				ok = false;
				break;
			}
			off += (size_t)w;
		}
		if (!ok)
			break;
	}

	if (ok && fsync(out) != 0)
		ok = false;
	close(out);
	close(in);

	if (ok && rename(tmp, bak) == 0)
		fsync_parent_dir(bak);
	else
		(void)unlink(tmp);
}

static int gpfs_dispatch(qtee_ctx_t *q, void *svc_ctx, void *buf, size_t buf_len)
{
	gpfs_svc_ctx_t *gctx = (gpfs_svc_ctx_t *)svc_ctx;
	uint32_t cmd_id;
	char path1[PATH_MAX], path2[PATH_MAX];

	if (buf_len < GPFS_SERVICE_BUF_LEN)
		return -1;

	atomic_fetch_add(&q->gpfs_calls, 1);
	memcpy(&cmd_id, buf, sizeof(cmd_id));

	pthread_mutex_lock(&gctx->lock);

	switch (cmd_id) {
	case TZ_GPFS_CMD_VERSION: {
		tz_gpfile_ver_rsp_t *rsp = (tz_gpfile_ver_rsp_t *)buf;
		rsp->cmd_id = cmd_id;
		rsp->version = GP_FS_VERSION;
		rsp->err = 0;
		QTEE_LOG_DBG(q, "GPFS version -> %u", GP_FS_VERSION);
		pthread_mutex_unlock(&gctx->lock);
		return 0;
	}
	case TZ_GPFS_CMD_FILE_READ:
	case TZ_GPFS_CMD_DATA_READ:
	case TZ_GPFS_CMD_PERSIST_READ: {
		tz_gpfile_read_req_t req;
		tz_gpfile_read_rsp_t *rsp = (tz_gpfile_read_rsp_t *)buf;
		memcpy(&req, buf, sizeof(req));
		req.pathname[TZ_CM_MAX_NAME_LEN - 1] = '\0';
		int mret;
		if (cmd_id == TZ_GPFS_CMD_FILE_READ)
			mret = map_qtee_path(q, req.pathname, path1, sizeof(path1));
		else
			mret = map_gpfs_path(q, cmd_id == TZ_GPFS_CMD_PERSIST_READ,
					     req.pathname, path1, sizeof(path1));
		rsp->cmd_id = cmd_id;
		rsp->num_bytes_read = 0;
		if (mret < 0) {
			rsp->err = -mret;
			pthread_mutex_unlock(&gctx->lock);
			return 0;
		}
		if (req.offset < 0) {
			rsp->err = EINVAL;
			pthread_mutex_unlock(&gctx->lock);
			return 0;
		}
		int fd = open(path1, O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
		if (fd < 0) {
			rsp->err = errno;
			QTEE_LOG_DBG(q, "GPFS read('%s') open err=%d", path1, rsp->err);
			pthread_mutex_unlock(&gctx->lock);
			return 0;
		}
		struct stat st;
		if (fstat(fd, &st) < 0) {
			rsp->err = errno;
			close(fd);
			pthread_mutex_unlock(&gctx->lock);
			return 0;
		}
		if (!S_ISREG(st.st_mode)) {
			rsp->err = EINVAL;
			close(fd);
			pthread_mutex_unlock(&gctx->lock);
			return 0;
		}
		size_t want = req.count > TZ_GPFS_FILE_SIZE ? TZ_GPFS_FILE_SIZE : req.count;
		size_t done = 0;
		int err = 0;
		while (done < want) {
			ssize_t r = pread(fd, rsp->buf + done, want - done,
					  (off_t)req.offset + (off_t)done);
			if (r < 0) {
				if (errno == EINTR)
					continue;
				err = errno;
				break;
			}
			if (r == 0)
				break;
			done += (size_t)r;
		}
		close(fd);
		rsp->err = err;
		rsp->num_bytes_read = (err == 0) ? (uint32_t)done : 0;
		QTEE_LOG_DBG(q, "GPFS read('%s', off=%d, want=%zu) -> err=%d got=%u",
			     path1, req.offset, want, rsp->err, rsp->num_bytes_read);
		pthread_mutex_unlock(&gctx->lock);
		return 0;
	}
	case TZ_GPFS_CMD_FILE_WRITE:
	case TZ_GPFS_CMD_DATA_WRITE:
	case TZ_GPFS_CMD_PERSIST_WRITE: {
		tz_gpfile_write_req_t *req = (tz_gpfile_write_req_t *)buf;
		tz_gpfile_write_rsp_t *rsp = (tz_gpfile_write_rsp_t *)buf;
		char name[TZ_CM_MAX_NAME_LEN];
		memcpy(name, req->pathname, sizeof(name));
		name[sizeof(name) - 1] = '\0';
		int32_t raw_off = req->offset;
		uint32_t backup = req->backup;
		size_t want = req->count > TZ_GPFS_FILE_SIZE ? TZ_GPFS_FILE_SIZE : req->count;

		int mret;
		if (cmd_id == TZ_GPFS_CMD_FILE_WRITE)
			mret = map_qtee_path(q, name, path1, sizeof(path1));
		else
			mret = map_gpfs_path(q, cmd_id == TZ_GPFS_CMD_PERSIST_WRITE,
					     name, path1, sizeof(path1));
		if (mret < 0 || raw_off < 0) {
			rsp->cmd_id = cmd_id;
			rsp->err = (mret < 0) ? -mret : EINVAL;
			rsp->num_bytes_written = 0;
			pthread_mutex_unlock(&gctx->lock);
			return 0;
		}

		ensure_parent_dir(path1);
		if (backup != 0)
			gpfs_backup_existing(path1, gctx);

		int err = 0;
		size_t done = 0;

		if (raw_off == 0) {
			/*
			 * Complete offset-0 write: stage to temp file + fsync + atomic
			 * rename + dir fsync so sealed FTS objects are never truncated,
			 * left with stale trailing bytes when shrinking, or torn on crash.
			 * Never create empty 0-byte placeholder files.
			 */
			if (want > 0) {
				char tmp_path[PATH_MAX];
				if (snprintf(tmp_path, sizeof(tmp_path), "%s.tmp.%ld.%llu",
					     path1, (long)getpid(),
					     (unsigned long long)++gctx->tmp_seq) >= (int)sizeof(tmp_path)) {
					err = ENAMETOOLONG;
				} else {
					int fd = open(tmp_path,
						      O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC | O_NOFOLLOW,
						      0600);
					if (fd < 0) {
						err = errno;
					} else {
						while (done < want) {
							ssize_t w = write(fd, req->buf + done, want - done);
							if (w < 0) {
								if (errno == EINTR)
									continue;
								err = errno;
								break;
							}
							if (w == 0) {
								err = EIO;
								break;
							}
							done += (size_t)w;
						}
						if (err == 0 && fsync(fd) != 0)
							err = errno;
						close(fd);
						if (err == 0) {
							if (rename(tmp_path, path1) != 0) {
								err = errno;
								(void)unlink(tmp_path);
							} else {
								fsync_parent_dir(path1);
							}
						} else {
							(void)unlink(tmp_path);
						}
					}
				}
			}
		} else {
			int fd = open(path1, O_CREAT | O_RDWR | O_CLOEXEC | O_NOFOLLOW, 0600);
			if (fd < 0) {
				err = errno;
			} else {
				struct stat st;
				if (fstat(fd, &st) < 0) {
					err = errno;
				} else if (!S_ISREG(st.st_mode)) {
					err = EINVAL;
				} else {
					while (done < want) {
						ssize_t w = pwrite(fd, req->buf + done, want - done,
								   (off_t)raw_off + (off_t)done);
						if (w < 0) {
							if (errno == EINTR)
								continue;
							err = errno;
							break;
						}
						if (w == 0) {
							err = EIO;
							break;
						}
						done += (size_t)w;
					}
					if (err == 0 && fsync(fd) != 0)
						err = errno;
				}
				close(fd);
			}
		}

		rsp->cmd_id = cmd_id;
		rsp->err = err;
		rsp->num_bytes_written = (err == 0) ? (uint32_t)done : 0;
		if (err == 0 && done > 0 && path_is_calibration_file(path1))
			atomic_fetch_add(&q->cal_save_count, 1);
		QTEE_LOG_DBG(q, "GPFS write('%s', off=%d, want=%zu, bak=%u) -> err=%d wrote=%u",
			     path1, raw_off, want, backup, rsp->err, rsp->num_bytes_written);
		pthread_mutex_unlock(&gctx->lock);
		return 0;
	}
	case TZ_GPFS_CMD_FILE_REMOVE:
	case TZ_GPFS_CMD_DATA_REMOVE:
	case TZ_GPFS_CMD_PERSIST_REMOVE: {
		tz_gpfile_remove_req_t req;
		tz_gpfile_err_rsp_t *rsp = (tz_gpfile_err_rsp_t *)buf;
		memcpy(&req, buf, sizeof(req));
		req.pathname[TZ_CM_MAX_NAME_LEN - 1] = '\0';
		int mret;
		if (cmd_id == TZ_GPFS_CMD_FILE_REMOVE)
			mret = map_qtee_path(q, req.pathname, path1, sizeof(path1));
		else
			mret = map_gpfs_path(q, cmd_id == TZ_GPFS_CMD_PERSIST_REMOVE,
					     req.pathname, path1, sizeof(path1));
		rsp->cmd_id = cmd_id;
		if (mret < 0) {
			rsp->err = -mret;
		} else {
			int r = unlink(path1);
			if (r < 0 && errno == EISDIR)
				r = rmdir(path1);
			rsp->err = (r < 0) ? errno : 0;
		}
		QTEE_LOG_DBG(q, "GPFS remove('%s') -> err=%d", path1, rsp->err);
		pthread_mutex_unlock(&gctx->lock);
		return 0;
	}
	case TZ_GPFS_CMD_FILE_RENAME:
	case TZ_GPFS_CMD_DATA_RENAME:
	case TZ_GPFS_CMD_PERSIST_RENAME: {
		tz_gpfile_rename_req_t req;
		tz_gpfile_err_rsp_t *rsp = (tz_gpfile_err_rsp_t *)buf;
		memcpy(&req, buf, sizeof(req));
		req.from[TZ_CM_MAX_NAME_LEN - 1] = '\0';
		req.to[TZ_CM_MAX_NAME_LEN - 1] = '\0';
		int m1, m2;
		if (cmd_id == TZ_GPFS_CMD_FILE_RENAME) {
			m1 = map_qtee_path(q, req.from, path1, sizeof(path1));
			m2 = map_qtee_path(q, req.to, path2, sizeof(path2));
		} else {
			bool persist = (cmd_id == TZ_GPFS_CMD_PERSIST_RENAME);
			m1 = map_gpfs_path(q, persist, req.from, path1, sizeof(path1));
			m2 = map_gpfs_path(q, persist, req.to, path2, sizeof(path2));
		}
		rsp->cmd_id = cmd_id;
		if (m1 < 0 || m2 < 0) {
			rsp->err = EINVAL;
		} else {
			ensure_parent_dir(path2);
			rsp->err = (rename(path1, path2) < 0) ? errno : 0;
			if (rsp->err == 0) {
				fsync_parent_dir(path2);
				if (path_is_calibration_file(path2))
					atomic_fetch_add(&q->cal_save_count, 1);
			}
		}
		pthread_mutex_unlock(&gctx->lock);
		return 0;
	}
	default: {
		tz_gpfile_err_rsp_t *rsp = (tz_gpfile_err_rsp_t *)buf;
		QTEE_LOG_DBG(q, "GPFS unsupported cmd 0x%x", cmd_id);
		rsp->cmd_id = cmd_id;
		rsp->err = -1;
		pthread_mutex_unlock(&gctx->lock);
		return 0;
	}
	}
}

/* ============================================================================
 * 3. Time Listener Dispatch (0x000b)
 * ========================================================================== */

static int time_dispatch(qtee_ctx_t *q, void *svc_ctx, void *buf, size_t buf_len)
{
	(void)svc_ctx;
	uint32_t cmd_id;
	struct timespec ts;

	if (buf_len < TZ_MAX_BUF_LEN)
		return -1;

	atomic_fetch_add(&q->time_calls, 1);
	memcpy(&cmd_id, buf, sizeof(cmd_id));

	switch (cmd_id) {
	case TZ_TIME_CMD_GET_UTC_SEC:
	case TZ_TIME_CMD_GET_HLOS_UTC: {
		tz_time_utc_rsp_t *rsp = (tz_time_utc_rsp_t *)buf;
		rsp->cmd_id = cmd_id;
		if (clock_gettime(CLOCK_REALTIME, &ts) == 0) {
			rsp->ts.tv_sec = (uint32_t)ts.tv_sec;
			rsp->ts.tv_nsec = (uint32_t)ts.tv_nsec;
			rsp->ret = 0;
		} else {
			rsp->ts.tv_sec = 0;
			rsp->ts.tv_nsec = 0;
			rsp->ret = -1;
		}
		return 0;
	}
	case TZ_TIME_CMD_GET_SYSTIME: {
		tz_time_sys_rsp_t *rsp = (tz_time_sys_rsp_t *)buf;
		struct tm gtm;
		rsp->cmd_id = cmd_id;
		memset(&rsp->tm, 0, sizeof(rsp->tm));
		if (clock_gettime(CLOCK_REALTIME, &ts) == 0 && gmtime_r(&ts.tv_sec, &gtm)) {
			rsp->tm.tm_sec = gtm.tm_sec;
			rsp->tm.tm_min = gtm.tm_min;
			rsp->tm.tm_hour = gtm.tm_hour;
			rsp->tm.tm_mday = gtm.tm_mday;
			rsp->tm.tm_mon = gtm.tm_mon;
			rsp->tm.tm_year = gtm.tm_year;
			rsp->tm.tm_wday = gtm.tm_wday;
			rsp->tm.tm_yday = gtm.tm_yday;
			rsp->tm.tm_isdst = gtm.tm_isdst;
			rsp->ret = 0;
		} else {
			rsp->ret = -1;
		}
		return 0;
	}
	case TZ_TIME_CMD_GET_TIME_MS: {
		tz_time_ms_rsp_t *rsp = (tz_time_ms_rsp_t *)buf;
		rsp->cmd_id = cmd_id;
		if (clock_gettime(CLOCK_REALTIME, &ts) == 0)
			rsp->ret = (uint64_t)ts.tv_sec * 1000ULL + (uint64_t)(ts.tv_nsec / 1000000L);
		else
			rsp->ret = (uint64_t)-1;
		return 0;
	}
	case TZ_TIME_CMD_END: {
		tz_file_int_rsp_t *rsp = (tz_file_int_rsp_t *)buf;
		rsp->cmd_id = cmd_id;
		rsp->ret = 0;
		return 0;
	}
	default: {
		tz_file_int_rsp_t *rsp = (tz_file_int_rsp_t *)buf;
		rsp->cmd_id = cmd_id;
		rsp->ret = -1;
		return 0;
	}
	}
}

/* ============================================================================
 * 4. RPMB Listener Dispatch (0x2000) over UFS BSG
 * ========================================================================== */

#define UFS_DWORD(b3, b2, b1, b0) \
	htobe32(((uint32_t)(b3) << 24) | ((uint32_t)(b2) << 16) | ((uint32_t)(b1) << 8) | (uint32_t)(b0))

static int ufs_bsg_read_desc(int fd, uint8_t idn, uint8_t index, uint8_t *out, uint16_t len)
{
	struct ufs_bsg_request req;
	struct ufs_bsg_reply rsp;
	struct sg_io_v4 sg;

	memset(&req, 0, sizeof(req));
	memset(&rsp, 0, sizeof(rsp));
	memset(&sg, 0, sizeof(sg));

	/* 0x16 = UTP_UPIU_QUERY_REQ (JEDEC UFS spec) */
	req.msgcode = 0x16;
	req.upiu_req.header.dword_0 = UFS_DWORD(0x16, 0, 0, 0);
	req.upiu_req.header.dword_1 = UFS_DWORD(0, 0x01 /* STD_READ */, 0, 0);
	req.upiu_req.header.dword_2 = UFS_DWORD(0, 0, (len >> 8) & 0xff, len & 0xff);
	req.upiu_req.qr.opcode = 0x01; /* READ_DESC */
	req.upiu_req.qr.idn = idn;
	req.upiu_req.qr.index = index;
	req.upiu_req.qr.selector = 0;
	req.upiu_req.qr.length = htobe16(len);

	sg.guard = 'Q';
	sg.protocol = BSG_PROTOCOL_SCSI;
	sg.subprotocol = BSG_SUB_PROTOCOL_SCSI_TRANSPORT;
	sg.request_len = sizeof(req);
	sg.request = (uintptr_t)&req;
	sg.response = (uintptr_t)&rsp;
	sg.max_response_len = sizeof(rsp);
	sg.din_xfer_len = len;
	sg.din_xferp = (uintptr_t)out;

	if (ioctl(fd, SG_IO, &sg) < 0)
		return -errno;
	if (sg.info || rsp.result)
		return -EIO;
	return 0;
}

static int rpmb_scsi_io(int fd, const uint8_t *cdb, uint8_t cdb_len,
			void *buf, uint32_t buf_len, bool to_dev)
{
	struct sg_io_v4 sg;
	uint8_t sense[96];

	memset(&sg, 0, sizeof(sg));
	memset(sense, 0, sizeof(sense));

	sg.guard = 'Q';
	sg.protocol = BSG_PROTOCOL_SCSI;
	sg.subprotocol = BSG_SUB_PROTOCOL_SCSI_CMD;
	sg.request_len = cdb_len;
	sg.request = (uintptr_t)cdb;
	sg.response = (uintptr_t)sense;
	sg.max_response_len = sizeof(sense);
	if (to_dev) {
		sg.dout_xfer_len = buf_len;
		sg.dout_xferp = (uintptr_t)buf;
	} else {
		sg.din_xfer_len = buf_len;
		sg.din_xferp = (uintptr_t)buf;
	}

	if (ioctl(fd, SG_IO, &sg) < 0)
		return -errno;
	if (sg.info)
		return -EIO;
	return 0;
}

static int rpmb_ufs_init_ctx(qtee_ctx_t *q, rpmb_svc_ctx_t *rctx)
{
	if (rctx->initialized)
		return 0;

	/* Locate /dev/bsg/ufs-bsg0 and the RPMB WLUN (:49476) node */
	snprintf(rctx->ufs_bsg_path, sizeof(rctx->ufs_bsg_path), "/dev/bsg/ufs-bsg0");
	rctx->rpmb_bsg_path[0] = '\0';

	DIR *d = opendir("/dev/bsg");
	if (d) {
		struct dirent *de;
		while ((de = readdir(d)) != NULL) {
			size_t n = strlen(de->d_name);
			if (n > 6 && strcmp(de->d_name + n - 6, ":49476") == 0) {
				snprintf(rctx->rpmb_bsg_path, sizeof(rctx->rpmb_bsg_path),
					 "/dev/bsg/%.100s", de->d_name);
				break;
			}
		}
		closedir(d);
	}
	if (!rctx->rpmb_bsg_path[0])
		return -ENODEV;

	int fd = open(rctx->ufs_bsg_path, O_RDWR | O_CLOEXEC);
	if (fd < 0)
		return -errno;

	uint8_t dev_desc[0x59] = {0};
	uint8_t geo_desc[0x48] = {0};
	uint8_t unit_desc[0x2d] = {0};

	int rc = ufs_bsg_read_desc(fd, 0x00 /* DEVICE */, 0, dev_desc, sizeof(dev_desc));
	if (rc == 0)
		rc = ufs_bsg_read_desc(fd, 0x07 /* GEOMETRY */, 0, geo_desc, sizeof(geo_desc));
	if (rc == 0)
		rc = ufs_bsg_read_desc(fd, 0x02 /* UNIT */, UPIU_RPMB_LUN, unit_desc, sizeof(unit_desc));
	close(fd);
	if (rc < 0)
		return rc;

	uint16_t spec = ((uint16_t)dev_desc[16] << 8) | dev_desc[17];
	rctx->rel_wr_count = geo_desc[23];
	if (spec < 0x300) {
		uint32_t blks = ((uint32_t)unit_desc[15] << 24) |
				((uint32_t)unit_desc[16] << 16) |
				((uint32_t)unit_desc[17] << 8) |
				(uint32_t)unit_desc[18];
		rctx->num_sectors = blks / 2;
	} else {
		rctx->num_sectors = (uint32_t)unit_desc[19] * 256U;
	}

	/* Issue initial REQUEST SENSE on RPMB WLUN to clear Unit Attention */
	int rfd = open(rctx->rpmb_bsg_path, O_RDWR | O_SYNC | O_CLOEXEC);
	if (rfd >= 0) {
		uint8_t cdb[6] = { 0x03, 0, 0, 0, 18, 0 };
		uint8_t sense[18] = {0};
		(void)rpmb_scsi_io(rfd, cdb, sizeof(cdb), sense, sizeof(sense), false);
		close(rfd);
	}

	rctx->initialized = true;
	QTEE_LOG_DBG(q, "RPMB UFS init ok: dev=%s spec=0x%x sectors=%u rel_wr=%u",
		     rctx->rpmb_bsg_path, spec, rctx->num_sectors, rctx->rel_wr_count);
	return 0;
}

static void make_rpmb_cdb(uint8_t cdb[12], uint8_t op, uint32_t xfer_bytes)
{
	memset(cdb, 0, 12);
	cdb[0] = op;        /* 0xB5 = SEC_OUT, 0xA2 = SEC_IN */
	cdb[1] = 0xEC;      /* JEDEC UFS RPMB security protocol */
	cdb[2] = 0x00;
	cdb[3] = 0x01;
	cdb[6] = (uint8_t)((xfer_bytes >> 24) & 0xff);
	cdb[7] = (uint8_t)((xfer_bytes >> 16) & 0xff);
	cdb[8] = (uint8_t)((xfer_bytes >> 8) & 0xff);
	cdb[9] = (uint8_t)(xfer_bytes & 0xff);
}

static int rpmb_dispatch(qtee_ctx_t *q, void *svc_ctx, void *buf, size_t buf_len)
{
	rpmb_svc_ctx_t *rctx = (rpmb_svc_ctx_t *)svc_ctx;
	uint32_t cmd_id;

	if (buf_len < TZ_MAX_BUF_LEN)
		return -1;

	atomic_fetch_add(&q->rpmb_calls, 1);
	memcpy(&cmd_id, buf, sizeof(cmd_id));
	QTEE_LOG_DBG(q, "RPMB listener invoked! cmd_id=0x%x", cmd_id);

	pthread_mutex_lock(&rctx->lock);

	switch (cmd_id) {
	case TZ_CM_CMD_RPMB_INIT: {
		tz_rpmb_init_req_t req;
		memcpy(&req, buf, sizeof(req));
		int st = rpmb_ufs_init_ctx(q, rctx);
		if (req.version >= 2) {
			tz_rpmb_init_rsp_v2_t rsp = {0};
			rsp.cmd_id = req.cmd_id;
			rsp.version = 2;
			rsp.status = st;
			rsp.num_sectors = rctx->num_sectors;
			rsp.rel_wr_count = rctx->rel_wr_count;
			rsp.dev_type = RPMB_UFS_DEV_TYPE;
			memcpy(buf, &rsp, sizeof(rsp));
		} else {
			tz_rpmb_init_rsp_v1_t rsp = {0};
			rsp.cmd_id = req.cmd_id;
			rsp.version = 1;
			rsp.status = st;
			rsp.num_sectors = rctx->num_sectors;
			rsp.rel_wr_count = rctx->rel_wr_count;
			memcpy(buf, &rsp, sizeof(rsp));
		}
		break;
	}
	case TZ_CM_CMD_RPMB_READ:
	case TZ_CM_CMD_RPMB_WRITE: {
		tz_rpmb_rw_req_t req;
		memcpy(&req, buf, sizeof(req));
		int st = rpmb_ufs_init_ctx(q, rctx);
		uint32_t resp_len = 0;

		bool bounds_ok = false;
		uint32_t wr_per = req.rel_wr_count ? req.rel_wr_count : rctx->rel_wr_count;
		if (st == 0 && req.num_sectors > 0 && rctx->rel_wr_count > 0 &&
		    req.req_buff_offset < buf_len &&
		    req.req_buff_len <= buf_len - req.req_buff_offset &&
		    buf_len > sizeof(tz_rpmb_rw_rsp_t)) {
			size_t rsp_avail = buf_len - sizeof(tz_rpmb_rw_rsp_t);
			if (cmd_id == TZ_CM_CMD_RPMB_READ) {
				size_t max_sectors = rsp_avail / RPMB_BLK_SIZE;
				uint64_t nreq = ((uint64_t)req.num_sectors + rctx->rel_wr_count - 1U) /
						rctx->rel_wr_count;
				bounds_ok = (req.num_sectors <= max_sectors) &&
					    (nreq <= req.req_buff_len / RPMB_BLK_SIZE);
			} else if (wr_per > 0 && wr_per <= rctx->rel_wr_count) {
				uint32_t ntrans = req.num_sectors / wr_per;
				bounds_ok = (rsp_avail >= RPMB_BLK_SIZE) &&
					    (ntrans > 0) &&
					    ((uint64_t)ntrans * wr_per * RPMB_BLK_SIZE <= req.req_buff_len);
			}
		}

		if (st == 0 && bounds_ok) {
			uint8_t *req_copy = malloc(req.req_buff_len ? req.req_buff_len : RPMB_BLK_SIZE);
			if (!req_copy) {
				st = -ENOMEM;
			} else {
				memcpy(req_copy, (uint8_t *)buf + req.req_buff_offset, req.req_buff_len);
				int fd = open(rctx->rpmb_bsg_path, O_RDWR | O_SYNC | O_CLOEXEC);
				if (fd < 0) {
					st = -errno;
				} else {
					uint8_t *out_ptr = (uint8_t *)buf + sizeof(tz_rpmb_rw_rsp_t);
					uint8_t cdb[12];
					if (cmd_id == TZ_CM_CMD_RPMB_READ) {
						uint32_t rem = req.num_sectors;
						uint32_t idx = 0;
						while (rem > 0 && st == 0) {
							uint32_t n = rem > rctx->rel_wr_count ? rctx->rel_wr_count : rem;
							make_rpmb_cdb(cdb, 0xB5, RPMB_BLK_SIZE);
							st = rpmb_scsi_io(fd, cdb, 12, req_copy + idx * RPMB_BLK_SIZE, RPMB_BLK_SIZE, true);
							if (st == 0) {
								make_rpmb_cdb(cdb, 0xA2, n * RPMB_BLK_SIZE);
								st = rpmb_scsi_io(fd, cdb, 12, out_ptr, n * RPMB_BLK_SIZE, false);
							}
							out_ptr += n * RPMB_BLK_SIZE;
							rem -= n;
							idx++;
						}
						resp_len = req.num_sectors * RPMB_BLK_SIZE;
					} else {
						static const uint8_t read_res_frame[RPMB_BLK_SIZE] = { [511] = 0x05 };
						uint32_t ntrans = req.num_sectors / wr_per;
						uint8_t *in_ptr = req_copy;
						for (uint32_t i = 0; i < ntrans && st == 0; i++) {
							make_rpmb_cdb(cdb, 0xB5, wr_per * RPMB_BLK_SIZE);
							st = rpmb_scsi_io(fd, cdb, 12, in_ptr, wr_per * RPMB_BLK_SIZE, true);
							if (st == 0) {
								make_rpmb_cdb(cdb, 0xB5, RPMB_BLK_SIZE);
								st = rpmb_scsi_io(fd, cdb, 12, (void *)read_res_frame, RPMB_BLK_SIZE, true);
							}
							if (st == 0) {
								make_rpmb_cdb(cdb, 0xA2, RPMB_BLK_SIZE);
								st = rpmb_scsi_io(fd, cdb, 12, out_ptr, RPMB_BLK_SIZE, false);
							}
							in_ptr += wr_per * RPMB_BLK_SIZE;
						}
						resp_len = RPMB_BLK_SIZE;
					}
					close(fd);
				}
				free(req_copy);
			}
		} else if (st == 0) {
			st = -EINVAL;
		}

		tz_rpmb_rw_rsp_t rsp = {
			.cmd_id = req.cmd_id,
			.status = st,
			.res_buff_len = resp_len,
			.res_buff_offset = sizeof(tz_rpmb_rw_rsp_t),
			.version = req.version,
		};
		memcpy(buf, &rsp, sizeof(rsp));
		break;
	}
	case TZ_CM_CMD_RPMB_PARTITION: {
		tz_rpmb_part_req_t req;
		memcpy(&req, buf, sizeof(req));
		tz_rpmb_part_rsp_t rsp = {
			.cmd_id = req.cmd_id,
			.status = -1,
			.num_partitions = 0,
			.rsp_buff_offset = sizeof(tz_rpmb_part_rsp_t),
		};
		memcpy(buf, &rsp, sizeof(rsp));
		break;
	}
	default:
		pthread_mutex_unlock(&rctx->lock);
		return -1;
	}

	pthread_mutex_unlock(&rctx->lock);
	return 0;
}

/* ============================================================================
 * IListenerCBO Callback Object Glue & Registration
 * ========================================================================== */

static int32_t listener_cbo_dispatch(qtee_ctx_t *q,
				     void *userdata,
				     uint32_t op,
				     struct tee_ioctl_param *params,
				     uint32_t num_params)
{
	qtee_listener_inst_t *inst = (qtee_listener_inst_t *)userdata;

	if (op == MINK_LISTENER_CBO_OP_WAIT) {
		struct timespec ts;
		pthread_mutex_lock(&inst->busy_lock);
		if (inst->busy) {
			clock_gettime(CLOCK_REALTIME, &ts);
			ts.tv_sec += 4;
			ts.tv_nsec += 500000000L;
			if (ts.tv_nsec >= 1000000000L) {
				ts.tv_sec += 1;
				ts.tv_nsec -= 1000000000L;
			}
			pthread_cond_timedwait(&inst->busy_cond, &inst->busy_lock, &ts);
		}
		pthread_mutex_unlock(&inst->busy_lock);
		return MINK_OK;
	}

	if (op != MINK_LISTENER_CBO_OP_REQUEST)
		return MINK_ERR_INVALID;

	/*
	 * IListenerCBO::request counts = (0, 2, 0, 4):
	 *   params[0] = UBUF_OUTPUT: uint32_t embeddedBufOffsets[] (set size = 0)
	 *   params[1] = UBUF_OUTPUT: uint32_t is64 (4 bytes = 0)
	 *   params[2..5] = OBJREF_OUTPUT: smo1..smo4 (TEE_OBJREF_NULL)
	 */
	if (num_params != 6 ||
	    params[0].attr != TEE_IOCTL_PARAM_ATTR_TYPE_UBUF_OUTPUT ||
	    params[1].attr != TEE_IOCTL_PARAM_ATTR_TYPE_UBUF_OUTPUT ||
	    params[1].b < sizeof(uint32_t))
		return MINK_ERR_INVALID;

	pthread_mutex_lock(&inst->busy_lock);
	if (inst->busy) {
		pthread_mutex_unlock(&inst->busy_lock);
		/* qcomtee_msg.h maps -EBUSY -> QCOMTEE_MSG_ERROR_BUSY (-99) */
		return -EBUSY;
	}
	inst->busy = true;
	pthread_mutex_unlock(&inst->busy_lock);

	int rc = -1;
	void *tmp = malloc(inst->shm.size);
	if (tmp) {
		memcpy(tmp, inst->shm.addr, inst->shm.size);
		rc = inst->dispatch(q, inst->svc_ctx, tmp, inst->shm.size);
		memcpy(inst->shm.addr, tmp, inst->shm.size);
		free(tmp);
	}

	pthread_mutex_lock(&inst->busy_lock);
	inst->busy = false;
	pthread_cond_signal(&inst->busy_cond);
	pthread_mutex_unlock(&inst->busy_lock);

	if (rc != 0)
		return MINK_ERR_GENERIC;

	/* Populate response params: no embedded memory objects */
	static uint32_t dummy_off = 0;
	static uint32_t zero_is64 = 0;
	params[0].a = (uintptr_t)&dummy_off;
	params[0].b = 0;
	params[1].a = (uintptr_t)&zero_is64;
	params[1].b = sizeof(zero_is64);
	for (int i = 2; i < 6; i++) {
		params[i].a = TEE_OBJREF_NULL;
		params[i].b = 0;
	}
	return MINK_OK;
}

static int register_one_listener(qtee_ctx_t *q,
				 qtee_listener_inst_t *inst,
				 uint32_t service_id,
				 const char *name,
				 size_t shm_size,
				 listener_dispatch_fn dispatch,
				 void *svc_ctx)
{
	memset(inst, 0, sizeof(*inst));
	inst->q = q;
	inst->service_id = service_id;
	inst->name = name;
	inst->dispatch = dispatch;
	inst->svc_ctx = svc_ctx;
	inst->shm.fd = -1;
	pthread_mutex_init(&inst->busy_lock, NULL);
	pthread_cond_init(&inst->busy_cond, NULL);

	if (qtee_shm_alloc(q, shm_size, &inst->shm) < 0) {
		QTEE_LOG_ERR("listener %s (0x%x): shm alloc %zu failed", name, service_id, shm_size);
		pthread_mutex_destroy(&inst->busy_lock);
		pthread_cond_destroy(&inst->busy_cond);
		return -1;
	}

	inst->cb_id = qtee_cb_register(q, listener_cbo_dispatch, NULL, inst);
	if (!inst->cb_id) {
		qtee_shm_free(&inst->shm);
		pthread_mutex_destroy(&inst->busy_lock);
		pthread_cond_destroy(&inst->busy_cond);
		return -1;
	}

	/* IRegisterListenerCBO::register(BI u32 id, OI cbo [USER], OI memRegion [MEM]) */
	struct tee_ioctl_param params[3];
	memset(params, 0, sizeof(params));
	params[0].attr = TEE_IOCTL_PARAM_ATTR_TYPE_UBUF_INPUT;
	params[0].a = (uintptr_t)&service_id;
	params[0].b = sizeof(service_id);
	params[1].attr = TEE_IOCTL_PARAM_ATTR_TYPE_OBJREF_INPUT;
	params[1].a = inst->cb_id;
	params[1].b = QCOMTEE_OBJREF_FLAG_USER;
	params[2].attr = TEE_IOCTL_PARAM_ATTR_TYPE_OBJREF_INPUT;
	params[2].a = (uint64_t)(uint32_t)inst->shm.id;
	params[2].b = QCOMTEE_OBJREF_FLAG_MEM;

	int32_t mink_ret = 0;
	if (qtee_invoke(q, q->reg_listener, MINK_REGLISTENER_OP_REGISTER,
			params, 3, &mink_ret) < 0 || mink_ret != MINK_OK) {
		QTEE_LOG_DBG(q, "listener %s (0x%x) register failed: mink_ret=%d (may already be registered by qtee_supplicant)",
			     name, service_id, mink_ret);
		qtee_cb_unregister(q, inst->cb_id);
		inst->cb_id = 0;
		qtee_shm_free(&inst->shm);
		pthread_mutex_destroy(&inst->busy_lock);
		pthread_cond_destroy(&inst->busy_cond);
		return -1;
	}

	inst->registered = true;
	QTEE_LOG_DBG(q, "registered QTEE listener %s (0x%x, shm=%zuB, cb=%llu)",
		     name, service_id, inst->shm.size, (unsigned long long)inst->cb_id);
	return 0;
}

static void unregister_one_listener(qtee_ctx_t *q, qtee_listener_inst_t *inst)
{
	if (!inst->registered)
		return;
	/* Note: QTEE releases cb_id when reg_listener is released */
	qtee_cb_unregister(q, inst->cb_id);
	inst->cb_id = 0;
	qtee_shm_free(&inst->shm);
	pthread_mutex_destroy(&inst->busy_lock);
	pthread_cond_destroy(&inst->busy_cond);
	inst->registered = false;
}

int qtee_listeners_start(qtee_ctx_t *q)
{
	if (mkdir_p(q->storage_dir, 0700) < 0)
		QTEE_LOG_ERR("failed to create storage_dir '%s': %s",
			     q->storage_dir, strerror(errno));

	qtee_listener_state_t *st = calloc(1, sizeof(*st));
	if (!st)
		return -ENOMEM;

	fs_ctx_init(&st->fs_ctx);
	pthread_mutex_init(&st->gpfs_ctx.lock, NULL);
	pthread_mutex_init(&st->rpmb_ctx.lock, NULL);
	q->listeners = st;

	/* Open CRegisterListenerCBO (UID 87) */
	uint32_t uid = MINK_UID_REGISTER_LISTENER_CBO;
	struct tee_ioctl_param params[2];
	memset(params, 0, sizeof(params));
	params[0].attr = TEE_IOCTL_PARAM_ATTR_TYPE_UBUF_INPUT;
	params[0].a = (uintptr_t)&uid;
	params[0].b = sizeof(uid);
	params[1].attr = TEE_IOCTL_PARAM_ATTR_TYPE_OBJREF_OUTPUT;

	int32_t mink_ret = 0;
	if (qtee_invoke(q, q->client_env, MINK_CLIENTENV_OP_OPEN,
			params, 2, &mink_ret) < 0 || mink_ret != MINK_OK) {
		QTEE_LOG_ERR("IClientEnv_open(CRegisterListenerCBO=87) failed: mink_ret=%d", mink_ret);
		return -1;
	}
	q->reg_listener = params[1].a;

	/* Register FS, Time, GPFS, and RPMB listeners (non-fatal if already registered) */
	(void)register_one_listener(q, &st->fs, QTEE_LISTENER_ID_FS, "FS",
				    FS_SERVICE_BUF_LEN, fs_dispatch, &st->fs_ctx);
	(void)register_one_listener(q, &st->time, QTEE_LISTENER_ID_TIME, "Time",
				    TIME_SERVICE_BUF_LEN, time_dispatch, NULL);
	(void)register_one_listener(q, &st->gpfs, QTEE_LISTENER_ID_GPFS, "GPFS",
				    GPFS_SERVICE_BUF_LEN, gpfs_dispatch, &st->gpfs_ctx);
	(void)register_one_listener(q, &st->rpmb, QTEE_LISTENER_ID_RPMB, "RPMB",
				    RPMB_SERVICE_BUF_LEN, rpmb_dispatch, &st->rpmb_ctx);
	return 0;
}

void qtee_listeners_stop(qtee_ctx_t *q)
{
	if (!q)
		return;
	/* Release CRegisterListenerCBO first so QTEE drops references to our CBOs */
	qtee_release_obj(q, &q->reg_listener);

	if (q->listeners) {
		unregister_one_listener(q, &q->listeners->rpmb);
		unregister_one_listener(q, &q->listeners->gpfs);
		unregister_one_listener(q, &q->listeners->time);
		unregister_one_listener(q, &q->listeners->fs);
		fs_ctx_destroy(&q->listeners->fs_ctx);
		pthread_mutex_destroy(&q->listeners->gpfs_ctx.lock);
		pthread_mutex_destroy(&q->listeners->rpmb_ctx.lock);
		free(q->listeners);
		q->listeners = NULL;
	}
}
