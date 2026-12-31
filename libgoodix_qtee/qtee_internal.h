/*
 * Internal definitions for libgoodix_qtee:
 *  - Linux /dev/tee0 QCOMTEE UAPI (self-contained for older linux-api-headers)
 *  - QTEE 5.2.0 MINK IPC interfaces & listeners
 *  - Goodix Milan-F (goodixfp64) TA wire protocol & /dev/goodix_fp ioctls
 *
 * SPDX-License-Identifier: LGPL-2.1-or-later
 */

#ifndef QTEE_INTERNAL_H
#define QTEE_INTERNAL_H

#include <pthread.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <sys/ioctl.h>
#include <linux/tee.h>

#include "goodix_qtee.h"

/* ============================================================================
 * 1. Linux 7.4 QCOMTEE /dev/tee0 UAPI fallbacks
 * ========================================================================== */

#ifndef TEE_IMPL_ID_QTEE
#define TEE_IMPL_ID_QTEE 4
#endif

#ifndef TEE_GEN_CAP_OBJREF
#define TEE_GEN_CAP_OBJREF (1U << 4)
#endif

#ifndef TEE_IOCTL_PARAM_ATTR_TYPE_UBUF_INPUT
#define TEE_IOCTL_PARAM_ATTR_TYPE_UBUF_INPUT    8
#define TEE_IOCTL_PARAM_ATTR_TYPE_UBUF_OUTPUT   9
#define TEE_IOCTL_PARAM_ATTR_TYPE_OBJREF_INPUT  11
#define TEE_IOCTL_PARAM_ATTR_TYPE_OBJREF_OUTPUT 12
#endif

#ifndef TEE_OBJREF_NULL
#define TEE_OBJREF_NULL (~0ULL)
#endif

#ifndef QCOMTEE_OBJREF_FLAG_TEE
#define QCOMTEE_OBJREF_FLAG_TEE  (1ULL << 0)
#define QCOMTEE_OBJREF_FLAG_USER (1ULL << 1)
#define QCOMTEE_OBJREF_FLAG_MEM  (1ULL << 2)
#endif

#ifndef TEE_IOC_OBJECT_INVOKE
struct qtee_ioctl_object_invoke_arg {
	uint64_t id;
	uint32_t op;
	uint32_t ret;
	uint32_t num_params;
	uint32_t pad;
	/* struct tee_ioctl_param params[] follows */
};
#define TEE_IOC_OBJECT_INVOKE _IOR(TEE_IOC_MAGIC, 10, struct tee_ioctl_buf_data)
#else
#define qtee_ioctl_object_invoke_arg tee_ioctl_object_invoke_arg
#endif

#define QTEE_OP_RELEASE      0xFFFFU
#define QTEE_MAX_PARAMS      64
#define QTEE_SUPPL_DISP_BUF  4096

/* MINK Object return codes */
#define MINK_OK              0
#define MINK_ERR_GENERIC     1
#define MINK_ERR_INVALID     2
#define MINK_ERR_SIZE_IN     3
#define MINK_ERR_SIZE_OUT    4
#define MINK_ERR_USERBASE    10
#define MINK_ERR_DEFUNCT    -90
#define MINK_ERR_ABORT      -91
#define MINK_ERR_BADOBJ     -92
#define MINK_ERR_NOSLOTS    -93
#define MINK_ERR_MAXARGS    -94
#define MINK_ERR_MAXDATA    -95
#define MINK_ERR_UNAVAIL    -96
#define MINK_ERR_KMEM       -97
#define MINK_ERR_REMOTE     -98
#define MINK_ERR_BUSY       -99

/* MINK Service UIDs & Opcodes */
#define MINK_CLIENTENV_OP_OPEN               0
#define MINK_CLIENTENV_OP_REGISTER_AS_CLIENT 2

#define MINK_UID_APP_LOADER                  3
#define MINK_UID_REGISTER_LISTENER_CBO       87  /* 0x57 */
#define MINK_UID_QSEECOM_COMPAT_APP_LOADER   122 /* 0x7a: CQSEEComCompatAppLoader */
#define MINK_UID_APP_CLIENT                  0x97

/* IQSEEComCompatAppLoader (UID 122) — note op 0/1 swapped vs IAppLoader! */
#define MINK_COMPAT_LOADER_OP_LOAD_REGION    0   /* (1,0,1,1): BI filename, OI mem, OO compat */
#define MINK_COMPAT_LOADER_OP_LOAD_BUFFER    1   /* (2,1,0,1) */
#define MINK_COMPAT_LOADER_OP_LOOKUP_TA      2   /* (1,1,0,1): BI appName, BO u32 arch, OO compat */
#define MINK_COMPAT_LOADER_ERR_ALREADY_LOADED 16
#define MINK_COMPAT_LOADER_ERR_NOT_LOADED     23

/* IQSEEComCompat */
#define MINK_COMPAT_OP_SEND_REQUEST          0   /* (4,2,4,0) */
#define MINK_COMPAT_OP_DISCONNECT            1   /* (0,0,0,0) */
#define MINK_COMPAT_OP_UNLOAD                2   /* (0,0,0,0) */

#define MINK_REGLISTENER_OP_REGISTER         0

#define MINK_LISTENER_CBO_OP_REQUEST         0
#define MINK_LISTENER_CBO_OP_WAIT            1

#define MINK_IIO_OP_GET_LENGTH               0
#define MINK_IIO_OP_READ_AT_OFFSET           1

/* Standard QTEE Listener Service IDs */
#define QTEE_LISTENER_ID_FS                  0x000aU
#define QTEE_LISTENER_ID_TIME                0x000bU
#define QTEE_LISTENER_ID_RPMB                0x2000U
#define QTEE_LISTENER_ID_GPFS                0x7000U

/* ============================================================================
 * 2. /dev/goodix_fp Kernel Driver IOCTLs (linux-7.4/drivers/misc/goodix_fp.c)
 * ========================================================================== */

#define GF_IOC_MAGIC          'g'
#define GF_IOC_INIT           _IOR(GF_IOC_MAGIC, 0, uint8_t)
#define GF_IOC_RESET          _IO(GF_IOC_MAGIC, 2)
#define GF_IOC_ENABLE_IRQ     _IO(GF_IOC_MAGIC, 3)
#define GF_IOC_DISABLE_IRQ    _IO(GF_IOC_MAGIC, 4)
#define GF_IOC_ENABLE_POWER   _IO(GF_IOC_MAGIC, 7)
#define GF_IOC_DISABLE_POWER  _IO(GF_IOC_MAGIC, 8)

/* ============================================================================
 * 3. Goodix Milan-F TA (goodixfp64) Wire Protocol
 * ========================================================================== */

#define GF_TARGET_CORE        1U
#define GF_TARGET_USER        2U
#define GF_TARGET_TEST        3U
#define GF_TARGET_DUMP        4U

#define GF_SHM_ALIGNED_LEN(n) (((uint32_t)(n) + 0x6fU) & ~0x3fU)
#define GF_LOG_BUF_SIZE       0x100010U  /* 1 MiB + 16 B */
#define GF_CMD_HEADER_LEN     0x6cU      /* 108 bytes */
#define GF_CONFIG_SIZE        0x238U     /* 568 bytes */
#define GF_IRQ_CMD_BUF_LEN    0x15800U   /* Covers +0x15608/+0x1560c/+0x15610+hdr */
#define GF_IRQ_SHM_SIZE       0x18000U   /* 96 KiB logical size */
#define GF_IRQ_SHM_SIZE_DBG   0x120000U  /* 1.125 MiB logical size with debug log */
#define GF_CMD_CMA_SHM_SIZE   0x401000U  /* 4 MiB + 4 KiB -> forces <4 GiB CMA PA on linux-7.4 */

/* tz_app_cmd_handler request (40 bytes) & response (8 bytes) */
typedef struct __attribute__((packed)) {
	uint32_t ion_buf_addr;  /* +0x00: 32-bit addr (patched by sendModifiedRequest) */
	uint32_t reserved_04;   /* +0x04: 0 */
	uint32_t token_id;      /* +0x08: CmdToken_id */
	uint32_t target;        /* +0x0c: GF_TARGET_* */
	uint64_t base_time;     /* +0x10: passed to gf_set_base_time() */
	uint32_t log_enable;    /* +0x18: 0=off, 1=on (+0x100010 bytes at shm+aligned_len) */
	uint32_t reserved_1c;   /* +0x1c: 0 */
	uint32_t cmd_id;        /* +0x20: GF_CMD_* */
	uint32_t buf_len;       /* +0x24: command payload length (>= 0x6c for target 1/3) */
} gf_qsee_req_t;

typedef struct __attribute__((packed)) {
	int32_t ta_errno;       /* +0x00: 0 = GF_SUCCESS, 1000..1128 = GF_ERROR_* */
	int32_t qsee_status;    /* +0x04: 0 = OK, -1 = shared buffer error */
} gf_qsee_rsp_t;

/* Common 108-byte (0x6c) header for target=1 and target=3 payloads */
typedef struct __attribute__((packed)) {
	uint8_t  reset_flag;    /* +0x00 OUT: 1 => HLOS must issue GF_IOC_RESET */
	uint8_t  pad_01[3];
	uint32_t mode;          /* +0x04 OUT: GF_MODE_* */
	uint32_t operation;     /* +0x08 OUT: GF_OP_* */
	int32_t  result;        /* +0x0c OUT: GF_ERROR_* */
	uint32_t op_array[10];  /* +0x10..+0x37 OUT */
	uint8_t  pad_38[12];
	uint32_t seq_no;        /* +0x44 IN */
	uint32_t ta_exec_time;  /* +0x48 OUT (ms) */
	char     cur_date[27];  /* +0x4c..+0x66 IN */
	uint8_t  log_lvl_flag;  /* +0x67 IN */
	uint8_t  pad_68[4];
} gf_cmd_header_t;

_Static_assert(sizeof(gf_qsee_req_t) == 40, "gf_qsee_req_t must be 40 bytes");
_Static_assert(sizeof(gf_qsee_rsp_t) == 8, "gf_qsee_rsp_t must be 8 bytes");
_Static_assert(sizeof(gf_cmd_header_t) == 0x6c, "gf_cmd_header_t must be 108 bytes");

/* Core command IDs (target = 1) */
enum {
	GF_CMD_DETECT_SENSOR             = 1000,
	GF_CMD_INIT                      = 1001,
	GF_CMD_EXIT                      = 1002,
	GF_CMD_INIT_FINISHED             = 1005,
	GF_CMD_PRE_ENROLL                = 1006,
	GF_CMD_ENROLL                    = 1007,
	GF_CMD_POST_ENROLL               = 1008,
	GF_CMD_CANCEL                    = 1009,
	GF_CMD_AUTHENTICATE              = 1010,
	GF_CMD_GET_AUTH_ID               = 1011,
	GF_CMD_SAVE                      = 1012,
	GF_CMD_REMOVE                    = 1013,
	GF_CMD_SET_ACTIVE_GROUP          = 1014,
	GF_CMD_ENUMERATE                 = 1015,
	GF_CMD_IRQ                       = 1016,
	GF_CMD_SCREEN_ON                 = 1017,
	GF_CMD_SCREEN_OFF                = 1018,
	GF_CMD_ENABLE_FINGERPRINT_MODULE = 1022,
	GF_CMD_UPDATE_STITCH             = 1085,
	GF_CMD_AUTHENTICATE_FINISH       = 1086,
	GF_CMD_GET_DEV_INFO              = 1089,
	GF_CMD_LOCKOUT                   = 1090,
	GF_CMD_RESET_LOCKOUT             = 1091,
	GF_CMD_INVALIDATE_AUTH_ID        = 1114,
};

/* Test command IDs (target = 3) */
enum {
	GF_CMD_TEST_SET_CONFIG           = 1058,
	GF_CMD_TEST_UNTRUSTED_ENROLL     = 1060,
	GF_CMD_TEST_UNTRUSTED_AUTH       = 1061,
	GF_CMD_TEST_UNTRUSTED_REMOVE     = 1062,
};

/* User command IDs (target = 2) */
enum {
	GF_USER_CMD_GET_LAST_ID          = 101,
	GF_USER_CMD_GET_AUTH_VER         = 102,
	GF_USER_CMD_ENUMERATE            = 103,
	GF_USER_CMD_SET_HMAC_KEY         = 109,
};

/* IRQ type bitmask (+0x6c in GF_CMD_IRQ) */
enum {
	GF_IRQ_FINGER_DOWN_MASK          = (1U << 1),   /* 0x0002 */
	GF_IRQ_FINGER_UP_MASK            = (1U << 2),   /* 0x0004 */
	GF_IRQ_IMAGE_MASK                = (1U << 7),   /* 0x0080 */
	GF_IRQ_RESET_MASK                = (1U << 8),   /* 0x0100 */
	GF_IRQ_ONE_FRAME_DONE_MASK       = (1U << 10),  /* 0x0400 */
	GF_IRQ_ESD_MASK                  = (1U << 11),  /* 0x0800 */
	GF_IRQ_FDT_REVERSE_MASK          = (1U << 14),  /* 0x4000 */
	GF_IRQ_NAV_MASK                  = (1U << 15),  /* 0x8000 */
};

/* IRQ state machine step (+0x98 / #152 in GF_CMD_IRQ, verified in gf_irq @ 0x52c48) */
enum {
	GF_IRQ_STEP_IDLE                 = 0,
	GF_IRQ_STEP_POLLING              = 1, /* Start here: gf_hw_get_irq_type() */
	GF_IRQ_STEP_POLLING_IMAGE        = 2, /* Milan-F continuous image polling */
	GF_IRQ_STEP_PRE_GET_IMAGE        = 3,
	GF_IRQ_STEP_GET_IMAGE            = 4,
	GF_IRQ_STEP_POST_GET_IMAGE       = 5,
	GF_IRQ_STEP_CLEAR_IRQ            = 6,
	GF_IRQ_STEP_PROCESS              = 7, /* Completed irq_process() */
	GF_IRQ_STEP_NEXT_FRAME           = 8,
};

/* Modes (+0x04 in gf_cmd_header_t) */
enum {
	GF_MODE_IMAGE                    = 0,
	GF_MODE_KEY                      = 1,
	GF_MODE_SLEEP                    = 2,
	GF_MODE_FF                       = 3,
	GF_MODE_NAV                      = 4,
	GF_MODE_FINGER_BASE              = 7,
	GF_MODE_IDLE                     = 8,
};

/* Operations (+0x08 in gf_cmd_header_t) */
enum {
	GF_OP_ENROLL                     = 0,
	GF_OP_AUTH_IMAGE                 = 1,
	GF_OP_AUTH_FF                    = 2,
	GF_OP_AUTH_SLEEP                 = 3,
	GF_OP_FINGER_BASE                = 5,
	GF_OP_TEST_UNTRUSTED_ENROLL      = 35,
	GF_OP_TEST_UNTRUSTED_AUTH        = 36,
	GF_OP_NONE                       = 52,
	GF_OP_LOCKOUT                    = 53,
};

/* Key GF_ERROR_* codes (from goodixfp64.elf err_table @ 0x6da7e0) */
enum {
	GF_SUCCESS                                  = 0,
	GF_ERROR_OUT_OF_MEMORY                      = 1001,
	GF_ERROR_OPEN_TA_FAILED                     = 1002,
	GF_ERROR_BAD_PARAMS                         = 1003,
	GF_ERROR_NO_SPACE                           = 1004,
	GF_ERROR_REACH_FINGERS_UPLIMIT              = 1005,
	GF_ERROR_NOT_MATCH                          = 1006,
	GF_ERROR_CANCELED                           = 1007,
	GF_ERROR_TIMEOUT                            = 1008,
	GF_ERROR_PREPROCESS_FAILED                  = 1009,
	GF_ERROR_GENERIC                            = 1010,
	GF_ERROR_ACQUIRED_PARTIAL                   = 1011,
	GF_ERROR_ACQUIRED_IMAGER_DIRTY              = 1012,
	GF_ERROR_DUPLICATE_FINGER                   = 1013,
	GF_ERROR_SPI_TRANSFER_ERROR                 = 1023,
	GF_ERROR_SPI_GENERAL_ERROR                  = 1024,
	GF_ERROR_FP_BUSY                            = 1032,
	GF_ERROR_OPEN_SECURE_OBJECT_FAILED          = 1033,
	GF_ERROR_CHIP_ID_NOT_CORRECT                = 1041,
	GF_ERROR_DUPLICATE_AREA                     = 1045,
	GF_ERROR_SPI_COMMUNICATION                  = 1046,
	GF_ERROR_FINGER_NOT_EXIST                   = 1047,
	GF_ERROR_TA_DEAD                            = 1049,
	GF_ERROR_INVALID_FINGER_PRESS               = 1052,
	GF_ERROR_INVALID_HAT_VERSION                = 1055,
	GF_ERROR_INVALID_CHALLENGE                  = 1056,
	GF_ERROR_UNTRUSTED_ENROLL                   = 1057,
	GF_ERROR_INVALID_BASE                       = 1058,
	GF_ERROR_SENSOR_BROKEN_CHECK_ALGO_ERROR     = 1060,
	GF_ERROR_SENSOR_IS_BROKEN                   = 1061,
	GF_ERROR_SENSOR_NOT_AVAILABLE               = 1062,
	GF_ERROR_MATCH_FAIL_AND_RETRY               = 1064,
	GF_ERROR_FINGER_NOT_LEAVE                   = 1065,
	GF_ERROR_UNKNOWN_CMD                        = 1070,
	GF_ERROR_NO_GROUP_ID                        = 1088,
	GF_ERROR_TOO_FAST                           = 1094,
	GF_ERROR_ALGO_DIRTY_FINGER                  = 1101,
	GF_ERROR_PREPROCESS_FAIL_AND_RETRY          = 1102,
	GF_ERROR_CRC_CHECK_FAILED_AND_RETRY         = 1103,
	GF_ERROR_ALGO_COVER_BROKEN                  = 1104,
	GF_ERROR_NEED_RESET                         = 1107,
	GF_ERROR_WRONG_REG_VALUE                    = 1108,
	GF_ERROR_TOO_SLOW                           = 1117,
	GF_ERROR_SWIPE_ENROLL_INCREASE_RATE_FAIL    = 1120,
	GF_ERROR_WRAPPER_ERROR                      = 1121,
	GF_ERROR_TEMPORARY_LOCKOUT                  = 1122,
	GF_ERROR_PERMANENT_LOCKOUT                  = 1123,
	GF_ERROR_DO_NOT_NOTIFY                      = 1125,
};

/* ============================================================================
 * 4. Internal QTEE MINK Transport & Listener Interfaces
 * ========================================================================== */

#define QTEE_MAX_CB_OBJS  32
#define QTEE_SUPPL_THREADS 4

typedef struct qtee_ctx qtee_ctx_t;

typedef struct {
	int      fd;
	int32_t  id;     /* kernel IDR shm id (passed as a with QCOMTEE_OBJREF_FLAG_MEM) */
	void    *addr;
	size_t   size;
} qtee_shm_t;

typedef int32_t (*qtee_cb_dispatch_fn)(qtee_ctx_t *q,
				       void *userdata,
				       uint32_t op,
				       struct tee_ioctl_param *params,
				       uint32_t num_params);
typedef void (*qtee_cb_release_fn)(void *userdata);

typedef struct {
	bool                in_use;
	uint64_t            id;
	qtee_cb_dispatch_fn dispatch;
	qtee_cb_release_fn  release;
	void               *userdata;
	int                 refs; /* guarded by cb_lock */
} qtee_cb_entry_t;

typedef struct qtee_listener_state qtee_listener_state_t;

struct qtee_ctx {
	_Atomic int      tee_fd;
	bool             debug;
	char             storage_dir[256];

	/* Callback object table & supplicant worker threads */
	pthread_mutex_t  cb_lock;
	qtee_cb_entry_t  cb_objs[QTEE_MAX_CB_OBJS];
	uint64_t         next_cb_id;
	pthread_t        suppl_threads[QTEE_SUPPL_THREADS];
	int              suppl_thread_count;
	_Atomic bool     stopping;

	/* Core QTEE objects (TEE_OBJREF_NULL when unused) */
	uint64_t         client_env;
	uint64_t         app_loader;
	uint64_t         reg_listener;
	uint64_t         app_ctrl;
	uint64_t         app_obj;      /* IQSEEComCompat / IAppLegacy */
	bool             app_loaded_by_us;

	/* Listener bookkeeping */
	qtee_listener_state_t *listeners;
	_Atomic uint32_t fs_calls;
	_Atomic uint32_t gpfs_calls;
	_Atomic uint32_t time_calls;
	_Atomic uint32_t rpmb_calls;
	_Atomic uint32_t cal_save_count;
};

/* Logging helper */
#define QTEE_LOG_ERR(fmt, ...)  fprintf(stderr, "[goodix_qtee] ERROR: " fmt "\n", ##__VA_ARGS__)
#define QTEE_LOG_DBG(q, fmt, ...) \
	do { \
		if ((q) && (q)->debug) \
			fprintf(stderr, "[goodix_qtee] " fmt "\n", ##__VA_ARGS__); \
	} while (0)

/* qtee_mink.c */
int  qtee_open(const char *tee_dev, const char *storage_dir, bool debug, qtee_ctx_t **out);
void qtee_close(qtee_ctx_t *q);

int  qtee_shm_alloc(qtee_ctx_t *q, size_t size, qtee_shm_t *out);
void qtee_shm_free(qtee_shm_t *shm);

int  qtee_invoke(qtee_ctx_t *q,
		 uint64_t obj_id,
		 uint32_t op,
		 struct tee_ioctl_param *params,
		 uint32_t num_params,
		 int32_t *mink_ret);
void qtee_release_obj(qtee_ctx_t *q, uint64_t *obj_id);

uint64_t qtee_cb_register(qtee_ctx_t *q,
			  qtee_cb_dispatch_fn dispatch,
			  qtee_cb_release_fn release,
			  void *userdata);
void qtee_cb_unregister(qtee_ctx_t *q, uint64_t cb_id);

int  qtee_load_split_ta(qtee_ctx_t *q,
			const char *ta_dir,
			const char *ta_name,
			const char *dist_name);
void qtee_unload_ta(qtee_ctx_t *q);

int  qtee_send_modified_cmd(qtee_ctx_t *q,
			    gf_qsee_req_t *req,
			    gf_qsee_rsp_t *rsp,
			    const qtee_shm_t *shm,
			    uint32_t shm_offset_in_req);

/* qtee_listeners.c */
int  qtee_listeners_start(qtee_ctx_t *q);
void qtee_listeners_stop(qtee_ctx_t *q);

#endif /* QTEE_INTERNAL_H */
