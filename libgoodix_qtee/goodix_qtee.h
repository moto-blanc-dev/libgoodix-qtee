/*
 * libgoodix_qtee - Userspace QTEE 5.2.0 client for Goodix Milan-F (goodixfp64)
 *
 * SPDX-License-Identifier: LGPL-2.1-or-later
 */

#ifndef GOODIX_QTEE_H
#define GOODIX_QTEE_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define GOODIX_QTEE_MAX_TEMPLATES 10

#define GOODIX_QTEE_DEFAULT_TEE_DEV     "/dev/tee0"
#define GOODIX_QTEE_DEFAULT_FP_DEV      "/dev/goodix_fp"
#define GOODIX_QTEE_DEFAULT_TA_DIR      "/mnt/fw_modem/image"
#define GOODIX_QTEE_DEFAULT_TA_NAME     "goodixfp64"
#define GOODIX_QTEE_DEFAULT_STORAGE_DIR "/var/lib/fprint/goodix_qtee"

typedef struct goodix_qtee goodix_qtee_t;

typedef enum {
	GOODIX_QTEE_OK            =  0,
	GOODIX_QTEE_ERR_IO        = -1,
	GOODIX_QTEE_ERR_TEE       = -2,
	GOODIX_QTEE_ERR_NOMEM     = -3,
	GOODIX_QTEE_ERR_INVAL     = -4,
	GOODIX_QTEE_ERR_CANCELLED = -5,
	GOODIX_QTEE_ERR_TIMEOUT   = -6,
	GOODIX_QTEE_ERR_BUSY      = -7,
	GOODIX_QTEE_ERR_TA        = -8,
	GOODIX_QTEE_ERR_NO_SPACE  = -9,
	GOODIX_QTEE_ERR_NOT_FOUND = -10,
	GOODIX_QTEE_ERR_HW_BROKEN = -11,
	GOODIX_QTEE_ERR_LOCKOUT   = -12,
} goodix_qtee_status_t;

typedef enum {
	GOODIX_QTEE_RETRY_NONE          = 0,
	GOODIX_QTEE_RETRY_GENERAL       = 1,
	GOODIX_QTEE_RETRY_TOO_SHORT     = 2,
	GOODIX_QTEE_RETRY_CENTER_FINGER = 3,
	GOODIX_QTEE_RETRY_REMOVE_FINGER = 4,
} goodix_qtee_retry_t;

typedef struct {
	const char *tee_dev;     /* NULL => GOODIX_QTEE_DEFAULT_TEE_DEV */
	const char *fp_dev;      /* NULL => GOODIX_QTEE_DEFAULT_FP_DEV */
	const char *ta_dir;      /* NULL => GOODIX_QTEE_DEFAULT_TA_DIR */
	const char *ta_name;     /* NULL => GOODIX_QTEE_DEFAULT_TA_NAME */
	const char *storage_dir; /* NULL => GOODIX_QTEE_DEFAULT_STORAGE_DIR */
	uint32_t    group_id;    /* Default active group ID (0) */
	bool        debug;       /* Also enabled when GOODIX_QTEE_DEBUG=1 */
} goodix_qtee_config_t;

typedef struct {
	uint32_t chip_type;
	char     chip_name[32];
	char     ta_version[32];
	char     build_date[32];
	uint32_t sensor_rows;
	uint32_t sensor_cols;
	uint32_t max_enroll_stages;
	uint32_t max_fingers;
	bool     swipe_enroll;
	uint8_t  vendor_id[16];
} goodix_qtee_info_t;

typedef struct {
	uint32_t group_id;
	uint32_t finger_id;
} goodix_qtee_template_t;

typedef struct {
	bool                done;              /* True when samples_remaining == 0 */
	bool                duplicate;         /* True if duplicate finger detected */
	uint32_t            group_id;
	uint32_t            finger_id;
	uint32_t            dup_finger_id;
	uint16_t            samples_remaining;
	goodix_qtee_retry_t retry;             /* Non-zero if scan failed and user should retry */
	int32_t             ta_errno;          /* Raw GF_ERROR_* (0 = GF_SUCCESS) */
	uint32_t            irq_type;          /* Raw GF_IRQ_* bitmask */
} goodix_qtee_enroll_event_t;

typedef struct {
	bool                matched;           /* True if a template matched */
	uint32_t            group_id;
	uint32_t            finger_id;
	goodix_qtee_retry_t retry;             /* Non-zero if capture quality retry (not clean no-match) */
	int32_t             ta_errno;          /* Raw GF_ERROR_* (0 = GF_SUCCESS, 1006 = NOT_MATCH) */
	uint32_t            irq_type;          /* Raw GF_IRQ_* bitmask */
} goodix_qtee_auth_result_t;

/* Populate cfg with defaults (also checks GOODIX_QTEE_DEBUG env var). */
void goodix_qtee_config_default(goodix_qtee_config_t *cfg);

/*
 * Open /dev/tee0 + /dev/goodix_fp, start QTEE supplicant & listeners, load
 * goodixfp64 TA, run DETECT_SENSOR -> TEST_SET_CONFIG(hat=0) -> INIT ->
 * INIT_FINISHED -> GET_DEV_INFO -> SET_ACTIVE_GROUP.
 */
int goodix_qtee_open(const goodix_qtee_config_t *cfg, goodix_qtee_t **out);

/* Cleanly exit TA, unload, stop listeners, and close device fds. */
void goodix_qtee_close(goodix_qtee_t *ctx);

/*
 * Put the sensor and TA into low-power idle (GF_MODE_SLEEP) without closing
 * /dev/goodix_fp or unloading goodixfp64. Flushes any deferred
 * GF_CMD_AUTHENTICATE_FINISH, services pending IRQs, cancels any active
 * operation, disables the fingerprint module, and masks /dev/goodix_fp IRQ
 * delivery so power-button presses while unlocked produce zero spurious IRQs
 * while preserving the loaded TA and calibrated FDT/image baselines.
 */
int goodix_qtee_suspend_idle(goodix_qtee_t *ctx);

/*
 * Wake the sensor and TA after goodix_qtee_suspend_idle(), re-enabling IRQ
 * delivery, restoring active mode, and servicing pending IRQs without
 * re-running GF_CMD_INIT_FINISHED.
 */
int goodix_qtee_resume_active(goodix_qtee_t *ctx);

/* Copy cached sensor/TA metadata populated during open(). */
int goodix_qtee_get_info(goodix_qtee_t *ctx, goodix_qtee_info_t *info);

/* Enumerate all enrolled templates in the active group. */
int goodix_qtee_enumerate(goodix_qtee_t *ctx,
			  goodix_qtee_template_t *out,
			  size_t max_count,
			  size_t *out_count);

/* Remove a single template by (group_id, finger_id). */
int goodix_qtee_remove(goodix_qtee_t *ctx, uint32_t group_id, uint32_t finger_id);

/* Remove all templates in group_id (sends finger_id=0 to TA). */
int goodix_qtee_remove_all(goodix_qtee_t *ctx, uint32_t group_id);

/*
 * Thread-safe cancellation: wakes any blocked enroll_step()/auth_wait()
 * immediately via internal eventfd.
 */
int goodix_qtee_cancel(goodix_qtee_t *ctx);

/* Clear pending cancellation state (called automatically by *_start()). */
int goodix_qtee_reset_cancel(goodix_qtee_t *ctx);

/* Begin enrollment session (PRE_ENROLL + ENROLL). */
int goodix_qtee_enroll_start(goodix_qtee_t *ctx, uint32_t group_id);

/*
 * Wait for one enrollment touch/progress event.
 * - cancel_fd: optional readable fd (e.g. g_cancellable_get_fd()) or -1.
 * - timeout_ms: < 0 for infinite wait.
 * Returns GOODIX_QTEE_OK with *ev populated (check ev->retry / ev->duplicate /
 * ev->done), or a negative goodix_qtee_status_t (e.g. GOODIX_QTEE_ERR_CANCELLED,
 * GOODIX_QTEE_ERR_NO_SPACE, GOODIX_QTEE_ERR_TIMEOUT).
 */
int goodix_qtee_enroll_step(goodix_qtee_t *ctx,
			    int cancel_fd,
			    int timeout_ms,
			    goodix_qtee_enroll_event_t *ev);

/* Commit enrolled template to TA FTS storage (SAVE + POST_ENROLL). */
int goodix_qtee_enroll_save(goodix_qtee_t *ctx,
			    uint32_t group_id,
			    uint32_t finger_id);

/* Abort an active enrollment session (CANCEL + POST_ENROLL). */
int goodix_qtee_enroll_cancel(goodix_qtee_t *ctx);

/* Begin authentication session (AUTHENTICATE). */
int goodix_qtee_auth_start(goodix_qtee_t *ctx,
			   uint32_t group_id,
			   uint64_t operation_id);

/*
 * Wait for one authentication scan result.
 * - cancel_fd: optional readable fd (e.g. g_cancellable_get_fd()) or -1.
 * - timeout_ms: < 0 for infinite wait.
 * On match, automatically finalizes with AUTHENTICATE_FINISH (and UPDATE_STITCH
 * when needed). On retryable capture error, returns GOODIX_QTEE_OK with
 * res->matched=false and res->retry != GOODIX_QTEE_RETRY_NONE.
 * On clean non-match, returns GOODIX_QTEE_OK with res->matched=false and
 * res->retry == GOODIX_QTEE_RETRY_NONE.
 */
int goodix_qtee_auth_wait(goodix_qtee_t *ctx,
			  int cancel_fd,
			  int timeout_ms,
			  goodix_qtee_auth_result_t *res);

/* Abort an active authentication session (GF_CMD_CANCEL). */
int goodix_qtee_auth_cancel(goodix_qtee_t *ctx);

/* Trigger GF_IOC_RESET, wait for sensor IRQ, and service GF_CMD_IRQ (bring-up test). */
int goodix_qtee_test_irq_reset(goodix_qtee_t *ctx, uint32_t *out_irq_type);

/*
 * Return the underlying /dev/goodix_fp descriptor for external poll/watch
 * integration (e.g. servicing idle FINGER_UP IRQs while keeping the device
 * open between operations), or -1 if unavailable.
 */
int goodix_qtee_get_irq_fd(const goodix_qtee_t *ctx);

/*
 * Drain and service any pending hardware IRQs via GF_CMD_IRQ so edge-triggered
 * IRQ lines never remain asserted HIGH between operations. Thread-safe.
 */
int goodix_qtee_service_pending_irqs(goodix_qtee_t *ctx);

/* Diagnostics helpers. */
int32_t goodix_qtee_get_last_ta_errno(const goodix_qtee_t *ctx);
const char *goodix_qtee_strerror(int status);
const char *goodix_qtee_ta_strerror(int32_t ta_errno);

#ifdef __cplusplus
}
#endif

#endif /* GOODIX_QTEE_H */
