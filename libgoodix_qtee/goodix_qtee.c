/*
 * goodix_qtee.c - Goodix Milan-F (goodixfp64) protocol & /dev/goodix_fp driver
 *
 * SPDX-License-Identifier: LGPL-2.1-or-later
 */

#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/input.h>
#include <poll.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/eventfd.h>
#include <sys/ioctl.h>
#include <time.h>
#include <unistd.h>

#include "goodix_qtee.h"
#include "qtee_internal.h"

#define GF_INIT_CAL_MAX_ATTEMPTS   10
#define GF_INIT_CAL_RETRY_DELAY_US (250U * 1000U)
#define GF_INIT_PWRKEY_WAIT_MAX_MS 1000
#define GF_AUTH_MAX_REARMS         3
#define GF_AUTH_MAX_MATCH_RETRIES  16

struct goodix_qtee {
	qtee_ctx_t          *q;
	int                  fp_fd;
	int                  cancel_efd;
	qtee_shm_t           cmd_shm;
	goodix_qtee_info_t   info;
	uint8_t              raw_config[GF_CONFIG_SIZE];
	uint32_t             active_group_id;
	uint32_t             seq_no;
	uint32_t             token_id;
	int32_t              last_ta_errno;
	bool                 debug;
	bool                 ta_initialized;
	bool                 suspended_idle;
	bool                 irq_disabled;
	bool                 pending_auth_finish;
	uint32_t             pending_auth_gid;
	uint32_t             pending_auth_fid;
	uint32_t             auth_group_id;
	uint64_t             auth_op_id;
	_Atomic bool         cancelled;
	pthread_mutex_t      io_lock;
};

/* ============================================================================
 * Helpers: time, error strings, and TA debug log dumping
 * ========================================================================== */

static uint64_t monotonic_ms(void)
{
	struct timespec ts;
	if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0)
		return 0;
	return (uint64_t)ts.tv_sec * 1000ULL + (uint64_t)(ts.tv_nsec / 1000000L);
}

static uint64_t realtime_us(void)
{
	struct timespec ts;
	if (clock_gettime(CLOCK_REALTIME, &ts) != 0)
		return 0;
	return (uint64_t)ts.tv_sec * 1000000ULL + (uint64_t)(ts.tv_nsec / 1000L);
}

static void format_cur_date(char out[27])
{
	struct timespec ts;
	struct tm tm;
	memset(out, 0, 27);
	if (clock_gettime(CLOCK_REALTIME, &ts) == 0 && localtime_r(&ts.tv_sec, &tm))
		strftime(out, 27, "%Y-%m-%d_%H:%M:%S", &tm);
}

static void dump_ta_logbuf(goodix_qtee_t *ctx, uint32_t cmd_id, uint32_t aligned_len)
{
	if (!ctx->debug || ctx->cmd_shm.size < aligned_len + 0x14)
		return;

	/*
	 * Verified in goodixfp64.elf gf_ta_get_logbuf (0x9e30):
	 *   +0x04 (u32): log_len
	 *   +0x08 (u32): total_len (wrapped)
	 *   +0x0c (u32): log_enable (1)
	 *   +0x10..    : ASCII log text (up to 0x100000 bytes)
	 */
	const uint8_t *log_area = (const uint8_t *)ctx->cmd_shm.addr + aligned_len;
	uint32_t log_len = 0, total_len = 0, enabled = 0;
	memcpy(&log_len, log_area + 4, sizeof(log_len));
	memcpy(&total_len, log_area + 8, sizeof(total_len));
	memcpy(&enabled, log_area + 12, sizeof(enabled));

	size_t max_bytes = ctx->cmd_shm.size - aligned_len - 16;
	if (max_bytes > 0x100000U)
		max_bytes = 0x100000U;

	size_t copy_len = (total_len > log_len) ? max_bytes : log_len;
	if (copy_len > max_bytes)
		copy_len = max_bytes;
	if (!enabled || copy_len == 0)
		return;

	const char *text = (const char *)(log_area + 16);
	fprintf(stderr, "--- [TA log cmd=%u (%zu bytes)] ---\n%.*s%s--- [end TA log] ---\n",
		cmd_id, copy_len, (int)copy_len, text,
		text[copy_len - 1] == '\n' ? "" : "\n");
}

static void drain_fp_irqs(int fp_fd)
{
	uint64_t seq = 0;
	while (read(fp_fd, &seq, sizeof(seq)) == (ssize_t)sizeof(seq)) {
		/* Discard coalesced boot/reset IRQs */
	}
}

/*
 * Best-effort check for whether KEY_POWER is currently held on any accessible
 * /dev/input/event* device (the Goodix sensor on blanc is embedded in the side
 * power button). Silently returns false if /dev/input is inaccessible (e.g.
 * under fprintd's systemd sandbox without char-input access).
 */
static bool is_power_key_pressed(void)
{
	DIR *dir = opendir("/dev/input");
	if (!dir)
		return false;

	bool pressed = false;
	struct dirent *de;
	while ((de = readdir(dir)) != NULL) {
		if (strncmp(de->d_name, "event", 5) != 0 ||
		    de->d_name[5] < '0' || de->d_name[5] > '9')
			continue;

		char path[300];
		int n = snprintf(path, sizeof(path), "/dev/input/%s", de->d_name);
		if (n < 0 || (size_t)n >= sizeof(path))
			continue;

		int fd = open(path, O_RDONLY | O_NONBLOCK | O_CLOEXEC);
		if (fd < 0)
			continue;

		unsigned char key_cap[(KEY_MAX + 7) / 8];
		memset(key_cap, 0, sizeof(key_cap));
		if (ioctl(fd, EVIOCGBIT(EV_KEY, sizeof(key_cap)), key_cap) >= 0 &&
		    (key_cap[KEY_POWER / 8] & (1U << (KEY_POWER % 8))) != 0) {
			unsigned char key_state[(KEY_MAX + 7) / 8];
			memset(key_state, 0, sizeof(key_state));
			if (ioctl(fd, EVIOCGKEY(sizeof(key_state)), key_state) >= 0 &&
			    (key_state[KEY_POWER / 8] & (1U << (KEY_POWER % 8))) != 0) {
				pressed = true;
			}
		}

		close(fd);
		if (pressed)
			break;
	}

	closedir(dir);
	return pressed;
}

static void wait_power_key_released(int max_wait_ms)
{
	if (!is_power_key_pressed())
		return;

	QTEE_LOG_ERR("KEY_POWER held before sensor calibration; waiting up to %dms for release",
		     max_wait_ms);
	for (int waited = 0; waited < max_wait_ms && is_power_key_pressed(); waited += 50)
		usleep(50U * 1000U);
}

static int map_ta_errno(int32_t ta_errno)
{
	switch (ta_errno) {
	case GF_SUCCESS:
		return GOODIX_QTEE_OK;
	case GF_ERROR_BAD_PARAMS:
		return GOODIX_QTEE_ERR_INVAL;
	case GF_ERROR_NO_SPACE:
	case GF_ERROR_REACH_FINGERS_UPLIMIT:
		return GOODIX_QTEE_ERR_NO_SPACE;
	case GF_ERROR_CANCELED:
		return GOODIX_QTEE_ERR_CANCELLED;
	case GF_ERROR_TIMEOUT:
		return GOODIX_QTEE_ERR_TIMEOUT;
	case GF_ERROR_FP_BUSY:
		return GOODIX_QTEE_ERR_BUSY;
	case GF_ERROR_FINGER_NOT_EXIST:
		return GOODIX_QTEE_ERR_NOT_FOUND;
	case GF_ERROR_SENSOR_IS_BROKEN:
	case GF_ERROR_SENSOR_NOT_AVAILABLE:
		return GOODIX_QTEE_ERR_HW_BROKEN;
	case GF_ERROR_TEMPORARY_LOCKOUT:
	case GF_ERROR_PERMANENT_LOCKOUT:
		return GOODIX_QTEE_ERR_LOCKOUT;
	default:
		return GOODIX_QTEE_ERR_TA;
	}
}

static goodix_qtee_retry_t map_retry_code(int32_t ta_errno, bool too_fast_flag)
{
	if (too_fast_flag || ta_errno == GF_ERROR_TOO_FAST)
		return GOODIX_QTEE_RETRY_TOO_SHORT;

	switch (ta_errno) {
	case GF_ERROR_ACQUIRED_PARTIAL:
	case GF_ERROR_DUPLICATE_AREA:
	case GF_ERROR_SENSOR_BROKEN_CHECK_ALGO_ERROR:
		return GOODIX_QTEE_RETRY_CENTER_FINGER;
	case GF_ERROR_FINGER_NOT_LEAVE:
	case GF_ERROR_DUPLICATE_FINGER:
	case GF_ERROR_ACQUIRED_IMAGER_DIRTY:
	case GF_ERROR_ALGO_DIRTY_FINGER:
	case GF_ERROR_ALGO_COVER_BROKEN:
		return GOODIX_QTEE_RETRY_REMOVE_FINGER;
	case GF_ERROR_PREPROCESS_FAILED:
	case GF_ERROR_PREPROCESS_FAIL_AND_RETRY:
	case GF_ERROR_MATCH_FAIL_AND_RETRY:
	case GF_ERROR_INVALID_FINGER_PRESS:
	case GF_ERROR_INVALID_BASE:
	case GF_ERROR_CRC_CHECK_FAILED_AND_RETRY:
	case GF_ERROR_TOO_SLOW:
	case GF_ERROR_SWIPE_ENROLL_INCREASE_RATE_FAIL:
		return GOODIX_QTEE_RETRY_GENERAL;
	default:
		return GOODIX_QTEE_RETRY_NONE;
	}
}

/* ============================================================================
 * Core TA Command Execution (caller holds ctx->io_lock)
 * ========================================================================== */

static int gf_send_cmd_locked(goodix_qtee_t *ctx,
			      uint32_t target,
			      uint32_t cmd_id,
			      uint32_t buf_len,
			      bool allow_auto_reset)
{
	/*
	 * Ensure at least 16 KiB is registered with QTEE (safe against TA structs
	 * like GET_DEV_INFO's 4752B chip_config @ +0x2f4 -> +0x1584, or
	 * AUTHENTICATE_FINISH's feature_study @ +0x80; cmd_shm is 4 MiB CMA).
	 */
	if (buf_len < 0x4000U)
		buf_len = 0x4000U;
	uint32_t aligned_len = GF_SHM_ALIGNED_LEN(buf_len);
	uint32_t log_len = ctx->debug ? GF_LOG_BUF_SIZE : 0;
	uint32_t need_shm = aligned_len + log_len;

	if (need_shm > ctx->cmd_shm.size) {
		QTEE_LOG_ERR("cmd %u needs %uB SHM, only %zuB allocated",
			     cmd_id, need_shm, ctx->cmd_shm.size);
		return GOODIX_QTEE_ERR_NOMEM;
	}

	if (target == GF_TARGET_CORE || target == GF_TARGET_TEST) {
		gf_cmd_header_t *hdr = (gf_cmd_header_t *)ctx->cmd_shm.addr;
		hdr->seq_no = ++ctx->seq_no;
		format_cur_date(hdr->cur_date);
		hdr->log_lvl_flag = ctx->debug ? 1 : 0;
	}

	if (ctx->debug)
		memset((uint8_t *)ctx->cmd_shm.addr + aligned_len, 0,
		       ctx->cmd_shm.size - aligned_len > 256 ? 256 : ctx->cmd_shm.size - aligned_len);

	gf_qsee_req_t req;
	gf_qsee_rsp_t rsp;
	memset(&req, 0, sizeof(req));
	memset(&rsp, 0, sizeof(rsp));

	req.ion_buf_addr = 0; /* Patched by IQSEEComCompat::sendModifiedRequest */
	req.token_id     = ++ctx->token_id;
	req.target       = target;
	req.base_time    = realtime_us();
	req.log_enable   = ctx->debug ? 1U : 0U;
	req.cmd_id       = cmd_id;
	req.buf_len      = buf_len;

	int rc = qtee_send_modified_cmd(ctx->q, &req, &rsp, &ctx->cmd_shm, 0);
	if (ctx->debug)
		dump_ta_logbuf(ctx, cmd_id, aligned_len);

	if (rc < 0) {
		QTEE_LOG_ERR("cmd %u (target=%u) QTEE transport failed: %d", cmd_id, target, rc);
		return GOODIX_QTEE_ERR_TEE;
	}

	if (rsp.qsee_status != 0) {
		QTEE_LOG_ERR("cmd %u qsee_status=%d ta_errno=%d",
			     cmd_id, rsp.qsee_status, rsp.ta_errno);
		ctx->last_ta_errno = rsp.ta_errno;
		return GOODIX_QTEE_ERR_TEE;
	}

	gf_cmd_header_t *hdr = (gf_cmd_header_t *)ctx->cmd_shm.addr;
	int32_t ta_err = rsp.ta_errno;
	if ((target == GF_TARGET_CORE || target == GF_TARGET_TEST) && ta_err == 0)
		ta_err = hdr->result;

	ctx->last_ta_errno = ta_err;

	QTEE_LOG_DBG(ctx->q, "cmd=%u target=%u -> ta_errno=%d (%s) hdr{rst=%u mode=%u op=%u res=%d exec=%uus}",
		     cmd_id, target, ta_err, goodix_qtee_ta_strerror(ta_err),
		     (target == GF_TARGET_CORE || target == GF_TARGET_TEST) ? hdr->reset_flag : 0,
		     (target == GF_TARGET_CORE || target == GF_TARGET_TEST) ? hdr->mode : 0,
		     (target == GF_TARGET_CORE || target == GF_TARGET_TEST) ? hdr->operation : 0,
		     (target == GF_TARGET_CORE || target == GF_TARGET_TEST) ? hdr->result : 0,
		     (target == GF_TARGET_CORE || target == GF_TARGET_TEST) ? hdr->ta_exec_time : 0);

	if (allow_auto_reset && (target == GF_TARGET_CORE || target == GF_TARGET_TEST) &&
	    hdr->reset_flag == 1 && ctx->fp_fd >= 0) {
		QTEE_LOG_DBG(ctx->q, "TA requested sensor HW reset (hdr.reset_flag=1)");
		if (ioctl(ctx->fp_fd, GF_IOC_RESET) < 0)
			QTEE_LOG_ERR("GF_IOC_RESET failed: %s", strerror(errno));
	}

	return map_ta_errno(ta_err);
}

static int gf_run_irq_from_step_locked(goodix_qtee_t *ctx,
				       uint32_t initial_step,
				       bool allow_auto_reset)
{
	uint8_t *buf = (uint8_t *)ctx->cmd_shm.addr;
	memset(buf, 0, GF_IRQ_CMD_BUF_LEN);

	uint32_t step = initial_step;
	memcpy(buf + 0x98, &step, sizeof(step));

	int rc = GOODIX_QTEE_OK;
	for (int iter = 0; iter < 32; iter++) {
		gf_cmd_header_t *hdr = (gf_cmd_header_t *)buf;
		hdr->reset_flag = 0;
		hdr->result = 0;

		rc = gf_send_cmd_locked(ctx, GF_TARGET_CORE, GF_CMD_IRQ,
					GF_IRQ_CMD_BUF_LEN, allow_auto_reset);
		if (rc == GOODIX_QTEE_ERR_TEE || rc == GOODIX_QTEE_ERR_IO)
			return rc;

		memcpy(&step, buf + 0x98, sizeof(step));
		uint32_t irq_type = 0;
		memcpy(&irq_type, buf + 0x6c, sizeof(irq_type));

		QTEE_LOG_DBG(ctx->q, "GF_CMD_IRQ iter=%d step=%u irq_type=0x%x ta=%d",
			     iter, step, irq_type, ctx->last_ta_errno);

		if (hdr->reset_flag == 1)
			break;

		/*
		 * Step through multi-phase Goodix IRQ handling without zeroing buf
		 * until the TA clears and acknowledges the sensor's hardware IRQ
		 * register (stopping early leaves edge-triggered GPIO 147 stuck HIGH):
		 *   - step 2 (POLLING_IMAGE): Milan-F finger-down -> image poll
		 *   - step 3..6 (PRE_GET_IMAGE..CLEAR_IRQ): split capture & IRQ clear
		 *   - step 8 (NEXT_FRAME): multi-frame capture continuation
		 */
		if (step == GF_IRQ_STEP_POLLING_IMAGE ||
		    step == GF_IRQ_STEP_PRE_GET_IMAGE ||
		    step == GF_IRQ_STEP_GET_IMAGE ||
		    step == GF_IRQ_STEP_POST_GET_IMAGE ||
		    step == GF_IRQ_STEP_CLEAR_IRQ ||
		    step == GF_IRQ_STEP_NEXT_FRAME) {
			/* Only honour cancel during early polling; let steps 3..6 clear HW IRQ */
			if (step == GF_IRQ_STEP_POLLING_IMAGE &&
			    atomic_load(&ctx->cancelled))
				return GOODIX_QTEE_ERR_CANCELLED;
			continue;
		}
		break;
	}
	return rc;
}

static int gf_run_irq_locked(goodix_qtee_t *ctx, bool allow_auto_reset)
{
	return gf_run_irq_from_step_locked(ctx, GF_IRQ_STEP_POLLING, allow_auto_reset);
}

/*
 * Wait briefly for a post-reset sensor IRQ and service it so the hardware
 * IRQ line returns LOW and the TA finishes reset recovery. Caller holds io_lock.
 * Returns true if a post-reset IRQ was received and serviced.
 */
static bool gf_service_post_reset_irq_locked(goodix_qtee_t *ctx, int timeout_ms)
{
	if (!ctx || ctx->fp_fd < 0 || !ctx->ta_initialized)
		return false;

	struct pollfd pfd = { .fd = ctx->fp_fd, .events = POLLIN };
	int pr = poll(&pfd, 1, timeout_ms);
	if (pr > 0 && (pfd.revents & POLLIN)) {
		uint64_t seq = 0;
		ssize_t r = read(ctx->fp_fd, &seq, sizeof(seq));
		if (r == (ssize_t)sizeof(seq)) {
			QTEE_LOG_DBG(ctx->q, "servicing post-reset IRQ seq=%llu",
				     (unsigned long long)seq);
			(void)gf_run_irq_locked(ctx, false);
			return true;
		}
	}
	return false;
}

/*
 * Service any unread hardware IRQs on /dev/goodix_fp via GF_CMD_IRQ rather
 * than discarding them with drain_fp_irqs(). An unacknowledged FINGER_UP,
 * FDT_REVERSE, ESD, or RESET IRQ leaves edge-triggered GPIO 147 asserted HIGH,
 * preventing any subsequent finger touch from raising a rising edge.
 * Caller must hold ctx->io_lock.
 */
static int gf_service_pending_irqs_locked(goodix_qtee_t *ctx)
{
	if (!ctx || ctx->fp_fd < 0 || !ctx->ta_initialized)
		return GOODIX_QTEE_OK;

	int rc = GOODIX_QTEE_OK;
	for (int i = 0; i < 4; i++) {
		uint64_t seq = 0;
		ssize_t r = read(ctx->fp_fd, &seq, sizeof(seq));
		if (r != (ssize_t)sizeof(seq))
			break;

		QTEE_LOG_DBG(ctx->q, "servicing pending idle IRQ seq=%llu (iter=%d)",
			     (unsigned long long)seq, i);
		rc = gf_run_irq_locked(ctx, true);
		if (rc == GOODIX_QTEE_ERR_TEE || rc == GOODIX_QTEE_ERR_IO)
			return rc;

		gf_cmd_header_t hdr;
		memcpy(&hdr, ctx->cmd_shm.addr, sizeof(hdr));
		uint32_t irq_type = 0;
		memcpy(&irq_type, (uint8_t *)ctx->cmd_shm.addr + 0x6c, sizeof(irq_type));
		QTEE_LOG_ERR("serviced pending idle IRQ seq=%llu iter=%d irq=0x%x ta=%d mode=%u op=%u rst=%u",
			     (unsigned long long)seq, i, irq_type, ctx->last_ta_errno,
			     hdr.mode, hdr.operation, hdr.reset_flag);
		if (hdr.reset_flag == 1)
			gf_service_post_reset_irq_locked(ctx, 100);
	}
	return GOODIX_QTEE_OK;
}

static bool gf_is_auth_op(uint32_t op)
{
	return op == GF_OP_AUTH_IMAGE ||
	       op == GF_OP_AUTH_FF ||
	       op == GF_OP_AUTH_SLEEP;
}

static int gf_send_authenticate_locked(goodix_qtee_t *ctx,
				       uint32_t group_id,
				       uint64_t operation_id)
{
	uint8_t *buf = (uint8_t *)ctx->cmd_shm.addr;
	memset(buf, 0, 0x90);

	uint32_t screen_on = 1;
	uint32_t special_flag = 0;
	memcpy(buf + 0x6c, &group_id, sizeof(group_id));
	memcpy(buf + 0x70, &operation_id, sizeof(operation_id));
	memcpy(buf + 0x78, &screen_on, sizeof(screen_on));
	memcpy(buf + 0x7c, &special_flag, sizeof(special_flag));

	return gf_send_cmd_locked(ctx, GF_TARGET_CORE, GF_CMD_AUTHENTICATE, 0x80, true);
}

/*
 * Force a real hardware mode transition to escape cur_chip_state=4 (FDT_UP)
 * or cur_chip_state=5 (IDLE) traps where hdr.operation still reports
 * GF_OP_AUTH_IMAGE:
 *   GF_CMD_CANCEL (GF_MODE_SLEEP, cur_chip_state=0)
 *     -> gf_service_pending_irqs_locked()
 *     -> GF_CMD_AUTHENTICATE (GF_MODE_IMAGE / FDT_DOWN, cur_chip_state=3)
 *
 * Issuing GF_CMD_CANCEL first ensures gf_hw_set_mode never short-circuits on
 * 0x599a0 ("chip mode is same"). Caller must hold ctx->io_lock.
 */
static int gf_rearm_authenticate_locked(goodix_qtee_t *ctx)
{
	uint8_t *buf = (uint8_t *)ctx->cmd_shm.addr;
	memset(buf, 0, 0x1000);
	int rc = gf_send_cmd_locked(ctx, GF_TARGET_CORE, GF_CMD_CANCEL, 0x1000, true);
	if (rc == GOODIX_QTEE_ERR_TEE || rc == GOODIX_QTEE_ERR_IO ||
	    rc == GOODIX_QTEE_ERR_HW_BROKEN)
		return rc;

	gf_cmd_header_t hdr;
	memcpy(&hdr, buf, sizeof(hdr));
	if (hdr.reset_flag == 1)
		(void)gf_service_post_reset_irq_locked(ctx, 150);

	rc = gf_service_pending_irqs_locked(ctx);
	if (rc != GOODIX_QTEE_OK)
		return rc;

	rc = gf_send_authenticate_locked(ctx, ctx->auth_group_id, ctx->auth_op_id);
	if (rc != GOODIX_QTEE_OK)
		return rc;

	memcpy(&hdr, buf, sizeof(hdr));
	if (hdr.reset_flag == 1) {
		(void)gf_service_post_reset_irq_locked(ctx, 150);
		memcpy(&hdr, buf, sizeof(hdr));
	}

	if (!gf_is_auth_op(hdr.operation) || hdr.mode != GF_MODE_IMAGE) {
		QTEE_LOG_ERR("re-arm AUTHENTICATE left unexpected state (mode=%u op=%u rst=%u ta=%d)",
			     hdr.mode, hdr.operation, hdr.reset_flag, ctx->last_ta_errno);
		return GOODIX_QTEE_ERR_HW_BROKEN;
	}
	return GOODIX_QTEE_OK;
}

/*
 * Remove Goodix's cached capacitive FDT finger-detect baseline before sensor
 * init. A drifted gf_fdt_base.so silently stops the sensor from raising
 * finger-down IRQs while init still succeeds and rewrites the stale file;
 * removing it forces fresh baseline calibration without touching templates or
 * OTP/factory calibration files.
 */
static void drop_stale_fdt_base(const qtee_ctx_t *q, const char *storage_dir)
{
	static const char *const names[] = {
		"gf_fdt_base.so",
		"gf_fdt_base.so.bak",
	};
	if (!storage_dir || !storage_dir[0])
		return;

	char path[4096];
	for (size_t i = 0; i < sizeof(names) / sizeof(names[0]); i++) {
		int n = snprintf(path, sizeof(path), "%s/%s", storage_dir, names[i]);
		if (n < 0 || (size_t)n >= sizeof(path))
			continue;
		if (unlink(path) == 0) {
			QTEE_LOG_DBG(q, "removed stale FDT baseline: %s", path);
		} else if (errno != ENOENT) {
			QTEE_LOG_ERR("cannot remove stale FDT baseline '%s': %s",
				     path, strerror(errno));
		}
	}
}

/*
 * Flush deferred GF_CMD_AUTHENTICATE_FINISH (1086) for adaptive template
 * study/save off the match critical path. Caller must hold ctx->io_lock.
 */
static void gf_flush_pending_auth_finish_locked(goodix_qtee_t *ctx,
						bool allow_auto_reset)
{
	if (!ctx->pending_auth_finish)
		return;

	uint32_t gid = ctx->pending_auth_gid;
	uint32_t fid = ctx->pending_auth_fid;
	ctx->pending_auth_finish = false;
	ctx->pending_auth_gid = 0;
	ctx->pending_auth_fid = 0;

	if (!ctx->ta_initialized || !ctx->q || !ctx->cmd_shm.addr)
		return;

	uint8_t *buf = (uint8_t *)ctx->cmd_shm.addr;
	memset(buf, 0, 0x1000);
	memcpy(buf + 0x78, &gid, sizeof(gid));
	memcpy(buf + 0x7c, &fid, sizeof(fid));
	int rc = gf_send_cmd_locked(ctx, GF_TARGET_CORE,
				    GF_CMD_AUTHENTICATE_FINISH, 0x1000,
				    allow_auto_reset);
	if (rc != GOODIX_QTEE_OK) {
		QTEE_LOG_DBG(ctx->q,
			     "deferred AUTHENTICATE_FINISH(gid=%u, fid=%u) rc=%d ta=%d",
			     gid, fid, rc, ctx->last_ta_errno);
	}
}

static bool gf_is_cancelled(goodix_qtee_t *ctx, int cancel_fd)
{
	if (atomic_load(&ctx->cancelled))
		return true;
	if (cancel_fd >= 0) {
		struct pollfd pfd = { .fd = cancel_fd, .events = POLLIN };
		int pr = poll(&pfd, 1, 0);
		if (pr > 0 && (pfd.revents & (POLLIN | POLLHUP | POLLERR)))
			return true;
	}
	return false;
}

static int wait_for_irq_event(goodix_qtee_t *ctx, int cancel_fd, int timeout_ms, uint64_t *seq_out)
{
	struct pollfd fds[3];
	nfds_t nfds = 0;

	fds[nfds].fd = ctx->fp_fd;
	fds[nfds].events = POLLIN;
	nfds++;

	fds[nfds].fd = ctx->cancel_efd;
	fds[nfds].events = POLLIN;
	nfds++;

	if (cancel_fd >= 0) {
		fds[nfds].fd = cancel_fd;
		fds[nfds].events = POLLIN;
		nfds++;
	}

	uint64_t deadline = (timeout_ms >= 0) ? (monotonic_ms() + (uint64_t)timeout_ms) : 0;

	for (;;) {
		if (atomic_load(&ctx->cancelled))
			return GOODIX_QTEE_ERR_CANCELLED;

		int wait_ms = -1;
		if (timeout_ms >= 0) {
			uint64_t now = monotonic_ms();
			if (now >= deadline)
				return GOODIX_QTEE_ERR_TIMEOUT;
			wait_ms = (int)(deadline - now);
		}

		int pr = poll(fds, nfds, wait_ms);
		if (pr < 0) {
			if (errno == EINTR)
				continue;
			return GOODIX_QTEE_ERR_IO;
		}
		if (pr == 0)
			return GOODIX_QTEE_ERR_TIMEOUT;

		if (fds[1].revents & POLLIN) {
			uint64_t v = 0;
			ssize_t r = read(ctx->cancel_efd, &v, sizeof(v));
			(void)r;
			return GOODIX_QTEE_ERR_CANCELLED;
		}
		if (cancel_fd >= 0 && nfds > 2 && (fds[2].revents & (POLLIN | POLLHUP | POLLERR)))
			return GOODIX_QTEE_ERR_CANCELLED;

		if (fds[0].revents & (POLLERR | POLLHUP | POLLNVAL))
			return GOODIX_QTEE_ERR_IO;

		if (fds[0].revents & POLLIN) {
			uint64_t seq = 0;
			ssize_t r = read(ctx->fp_fd, &seq, sizeof(seq));
			if (r == (ssize_t)sizeof(seq)) {
				if (seq_out)
					*seq_out = seq;
				return GOODIX_QTEE_OK;
			}
			if (r < 0 && (errno == EAGAIN || errno == EINTR))
				continue;
			return GOODIX_QTEE_ERR_IO;
		}
	}
}

/* ============================================================================
 * Public Lifecycle API
 * ========================================================================== */

void goodix_qtee_config_default(goodix_qtee_config_t *cfg)
{
	if (!cfg)
		return;
	memset(cfg, 0, sizeof(*cfg));
	cfg->tee_dev     = GOODIX_QTEE_DEFAULT_TEE_DEV;
	cfg->fp_dev      = GOODIX_QTEE_DEFAULT_FP_DEV;
	cfg->ta_dir      = GOODIX_QTEE_DEFAULT_TA_DIR;
	cfg->ta_name     = GOODIX_QTEE_DEFAULT_TA_NAME;
	cfg->storage_dir = GOODIX_QTEE_DEFAULT_STORAGE_DIR;
	cfg->group_id    = 0;

	const char *env = getenv("GOODIX_QTEE_DEBUG");
	cfg->debug = (env && env[0] && strcmp(env, "0") != 0);
}

static int ta_init_sequence(goodix_qtee_t *ctx, uint32_t group_id, bool *out_cal_saved)
{
	uint8_t *buf = (uint8_t *)ctx->cmd_shm.addr;
	int rc;

	if (out_cal_saved)
		*out_cal_saved = false;

	/* 1. GF_CMD_DETECT_SENSOR (1000) */
	memset(buf, 0, 0x2c0);
	buf[0x2a8] = 0; /* detect_flag = 0 */
	rc = gf_send_cmd_locked(ctx, GF_TARGET_CORE, GF_CMD_DETECT_SENSOR, 0x2ac, true);
	if (rc != GOODIX_QTEE_OK) {
		QTEE_LOG_ERR("GF_CMD_DETECT_SENSOR failed: %s (ta=%d [%s])",
			     goodix_qtee_strerror(rc), ctx->last_ta_errno,
			     goodix_qtee_ta_strerror(ctx->last_ta_errno));
		return rc;
	}
	memcpy(ctx->raw_config, buf + 0x70, GF_CONFIG_SIZE);

	/*
	 * 2. GF_CMD_TEST_SET_CONFIG (target=3, 1058):
	 *    - g_config[96]  = 0: disable Android Keymaster HAT check so standard
	 *      persistent GF_CMD_ENROLL succeeds on mainline Linux without Keymaster.
	 *    - g_config[413] = 0: disable external anti-spoof (asp_model) requirement
	 *      in gfp_algo_init (verified @ gf_algo_cfg_init 0x33788 / gfp_algo_init 0xb3dcc).
	 *    - g_config[380] = 0: disable external palm model requirement (0x33798 / 0xb3e04).
	 */
	QTEE_LOG_DBG(ctx->q, "DETECT_SENSOR ok: chip_type=%u, hat=%u, swipe=%u, fake=%u, palm=%u, stages=%u",
		     *(uint32_t *)(ctx->raw_config + 0),
		     ctx->raw_config[96],
		     ctx->raw_config[99],
		     ctx->raw_config[413],
		     ctx->raw_config[380],
		     *(uint32_t *)(ctx->raw_config + 136));

	ctx->raw_config[96]  = 0; /* support_hw_auth_token = 0 */
	ctx->raw_config[413] = 0; /* enable_fake = 0 (no external asp_model) */
	uint32_t zero_u32 = 0;
	memcpy(ctx->raw_config + 380, &zero_u32, sizeof(zero_u32)); /* enable_palm = 0 */

	memset(buf, 0, 0x2c0);
	memcpy(buf + 0x70, ctx->raw_config, GF_CONFIG_SIZE);
	rc = gf_send_cmd_locked(ctx, GF_TARGET_TEST, GF_CMD_TEST_SET_CONFIG, 0x2ac, true);
	if (rc != GOODIX_QTEE_OK) {
		QTEE_LOG_ERR("GF_CMD_TEST_SET_CONFIG failed: %s (ta=%d [%s])",
			     goodix_qtee_strerror(rc), ctx->last_ta_errno,
			     goodix_qtee_ta_strerror(ctx->last_ta_errno));
		return rc;
	}
	memcpy(ctx->raw_config, buf + 0x70, GF_CONFIG_SIZE);

	memcpy(&ctx->info.chip_type, ctx->raw_config + 0, sizeof(uint32_t));
	uint32_t max_fingers = 0, enroll_stages = 0;
	memcpy(&max_fingers, ctx->raw_config + 12, sizeof(uint32_t));
	memcpy(&enroll_stages, ctx->raw_config + 136, sizeof(uint32_t));
	ctx->info.max_fingers = (max_fingers > 0 && max_fingers <= GOODIX_QTEE_MAX_TEMPLATES)
				? max_fingers : GOODIX_QTEE_MAX_TEMPLATES;
	ctx->info.max_enroll_stages = (enroll_stages >= 5 && enroll_stages <= 20)
				      ? enroll_stages : 15;
	ctx->info.swipe_enroll = (ctx->raw_config[99] != 0);

	/* 3. GF_CMD_INIT (1001) */
	memset(buf, 0, 0x180);
	rc = gf_send_cmd_locked(ctx, GF_TARGET_CORE, GF_CMD_INIT, 0x170, true);
	if (rc != GOODIX_QTEE_OK) {
		QTEE_LOG_ERR("GF_CMD_INIT failed: %s (ta=%d [%s])",
			     goodix_qtee_strerror(rc), ctx->last_ta_errno,
			     goodix_qtee_ta_strerror(ctx->last_ta_errno));
		return rc;
	}
	memcpy(&ctx->info.sensor_rows, buf + 0x70, sizeof(uint32_t));
	memcpy(&ctx->info.sensor_cols, buf + 0x74, sizeof(uint32_t));
	memcpy(ctx->info.vendor_id, buf + 0x88, sizeof(ctx->info.vendor_id));

	/* 4. GF_CMD_INIT_FINISHED (1005) */
	bool pwr_held_before = is_power_key_pressed();
	uint32_t cal_before = atomic_load(&ctx->q->cal_save_count);
	memset(buf, 0, 0x90);
	rc = gf_send_cmd_locked(ctx, GF_TARGET_CORE, GF_CMD_INIT_FINISHED, 0x80, true);
	if (rc != GOODIX_QTEE_OK) {
		QTEE_LOG_ERR("GF_CMD_INIT_FINISHED failed: %s (ta=%d [%s])",
			     goodix_qtee_strerror(rc), ctx->last_ta_errno,
			     goodix_qtee_ta_strerror(ctx->last_ta_errno));
		return rc;
	}
	bool pwr_held_after = is_power_key_pressed();
	bool cal_saved = (atomic_load(&ctx->q->cal_save_count) > cal_before) &&
			 !pwr_held_before && !pwr_held_after;
	if (out_cal_saved)
		*out_cal_saved = cal_saved;
	if (!cal_saved) {
		/*
		 * Verified in goodixfp64.b01 (base_update_all @ 0x2f0e0 &
		 * gf_base_update_finger_base @ 0x30650): when a finger touches
		 * the side power button during GF_CMD_INIT_FINISHED, either
		 * base_update_all(is_init=1) skips gf_calibration.so (cal_saved==0)
		 * or a partial/lifting power-key press contaminates FDT sample #1
		 * (0x2f190) while still saving gf_calibration.so. Both return
		 * GF_SUCCESS with poisoned gf_fdt_base.so + HW FDT-DOWN registers.
		 */
		ctx->last_ta_errno = GF_ERROR_INVALID_BASE;
		return GOODIX_QTEE_ERR_BUSY;
	}

	/* 5. GF_CMD_GET_DEV_INFO (1089) — gf_milan_get_chip_config writes 4752B @ +0x2f4 */
	memset(buf, 0, 0x2000);
	if (gf_send_cmd_locked(ctx, GF_TARGET_CORE, GF_CMD_GET_DEV_INFO, 0x2000, true) == GOODIX_QTEE_OK) {
		snprintf(ctx->info.ta_version, sizeof(ctx->info.ta_version), "%.31s", (const char *)(buf + 0x80));
		snprintf(ctx->info.build_date, sizeof(ctx->info.build_date), "%.31s", (const char *)(buf + 0x2b0));
		snprintf(ctx->info.chip_name, sizeof(ctx->info.chip_name), "%.16s", (const char *)(buf + 0x2d0));
		uint32_t r = 0, c = 0;
		memcpy(&r, buf + 0x2e0, sizeof(uint32_t));
		memcpy(&c, buf + 0x2e4, sizeof(uint32_t));
		if (r && c) {
			ctx->info.sensor_rows = r;
			ctx->info.sensor_cols = c;
		}
	}

	/* 6. GF_CMD_SET_ACTIVE_GROUP (1014) */
	memset(buf, 0, 0x100);
	memcpy(buf + 0x6c, &group_id, sizeof(group_id));
	/* Pass Android path; our QTEE FS listener remaps it into cfg->storage_dir */
	snprintf((char *)(buf + 0x70), 128, "/data/vendor_de/0/fpdata/");
	rc = gf_send_cmd_locked(ctx, GF_TARGET_CORE, GF_CMD_SET_ACTIVE_GROUP, 0xf0, true);
	if (rc != GOODIX_QTEE_OK) {
		QTEE_LOG_ERR("GF_CMD_SET_ACTIVE_GROUP(%u) failed: %s (ta=%d [%s])",
			     group_id, goodix_qtee_strerror(rc), ctx->last_ta_errno,
			     goodix_qtee_ta_strerror(ctx->last_ta_errno));
		return rc;
	}
	ctx->active_group_id = group_id;

	/* 7. Screen-on + enable fingerprint module (best-effort) */
	memset(buf, 0, 0x80);
	(void)gf_send_cmd_locked(ctx, GF_TARGET_CORE, GF_CMD_SCREEN_ON, 0x6c, true);

	memset(buf, 0, 0x80);
	buf[0x6c] = 1;
	(void)gf_send_cmd_locked(ctx, GF_TARGET_CORE, GF_CMD_ENABLE_FINGERPRINT_MODULE, 0x70, true);

	ctx->ta_initialized = true;
	(void)gf_service_pending_irqs_locked(ctx);
	return GOODIX_QTEE_OK;
}

static int load_ta_from_dirs(qtee_ctx_t *q, const char *ta_dir, const char *ta_name)
{
	const char *search_dirs[] = {
		ta_dir,
		"/mnt/fw_modem/image",
		"/lib/firmware/qcom/alor/motorola/blanc",
		"/vendor/firmware_mnt/image",
	};
	for (size_t i = 0; i < sizeof(search_dirs) / sizeof(search_dirs[0]); i++) {
		if (!search_dirs[i])
			continue;
		if (i > 0 && search_dirs[0] && strcmp(search_dirs[i], search_dirs[0]) == 0)
			continue;
		if (qtee_load_split_ta(q, search_dirs[i], ta_name, "fingerprint") == 0)
			return 0;
	}
	return -1;
}

int goodix_qtee_open(const goodix_qtee_config_t *user_cfg, goodix_qtee_t **out)
{
	goodix_qtee_config_t cfg;
	goodix_qtee_config_default(&cfg);

	if (!out)
		return GOODIX_QTEE_ERR_INVAL;
	*out = NULL;

	if (user_cfg) {
		if (user_cfg->tee_dev)     cfg.tee_dev     = user_cfg->tee_dev;
		if (user_cfg->fp_dev)      cfg.fp_dev      = user_cfg->fp_dev;
		if (user_cfg->ta_dir)      cfg.ta_dir      = user_cfg->ta_dir;
		if (user_cfg->ta_name)     cfg.ta_name     = user_cfg->ta_name;
		if (user_cfg->storage_dir) cfg.storage_dir = user_cfg->storage_dir;
		cfg.group_id = user_cfg->group_id;
		if (user_cfg->debug)       cfg.debug       = true;
	}

	goodix_qtee_t *ctx = calloc(1, sizeof(*ctx));
	if (!ctx)
		return GOODIX_QTEE_ERR_NOMEM;

	ctx->fp_fd = -1;
	ctx->cancel_efd = -1;
	ctx->cmd_shm.fd = -1;
	ctx->debug = cfg.debug;
	atomic_init(&ctx->cancelled, false);
	pthread_mutex_init(&ctx->io_lock, NULL);

	ctx->cancel_efd = eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
	if (ctx->cancel_efd < 0) {
		goodix_qtee_close(ctx);
		return GOODIX_QTEE_ERR_IO;
	}

	if (qtee_open(cfg.tee_dev, cfg.storage_dir, cfg.debug, &ctx->q) < 0) {
		goodix_qtee_close(ctx);
		return GOODIX_QTEE_ERR_TEE;
	}

	if (qtee_listeners_start(ctx->q) < 0) {
		goodix_qtee_close(ctx);
		return GOODIX_QTEE_ERR_TEE;
	}

	/* Load goodixfp64 TA from configured dir or standard fallback paths */
	if (load_ta_from_dirs(ctx->q, cfg.ta_dir, cfg.ta_name) != 0) {
		QTEE_LOG_ERR("failed to load TA '%s'", cfg.ta_name);
		goodix_qtee_close(ctx);
		return GOODIX_QTEE_ERR_TEE;
	}

	/*
	 * CRITICAL (kernel-analyst #21): On linux-7.4 blanc, TEE_IOC_SHM_ALLOC
	 * for size <= 4 MiB allocates from ZONE_NORMAL (> 4 GiB PA), whereas
	 * size > 4 MiB (e.g. 0x401000 = 4 MiB + 4 KiB) hits dma_alloc_contiguous()
	 * in 64 MiB CMA (< 4 GiB PA), which goodixfp64's 32-bit ion_buf_addr requires!
	 */
	size_t shm_sz = GF_CMD_CMA_SHM_SIZE;
	if (qtee_shm_alloc(ctx->q, shm_sz, &ctx->cmd_shm) < 0) {
		QTEE_LOG_ERR("failed to allocate %zuB command SHM", shm_sz);
		goodix_qtee_close(ctx);
		return GOODIX_QTEE_ERR_NOMEM;
	}

	/* Open /dev/goodix_fp (automatically powers on sensor, enables IRQ, runs 3ms HW reset) */
	ctx->fp_fd = open(cfg.fp_dev, O_RDWR | O_NONBLOCK | O_CLOEXEC);
	if (ctx->fp_fd < 0) {
		QTEE_LOG_ERR("open('%s') failed: %s", cfg.fp_dev, strerror(errno));
		goodix_qtee_close(ctx);
		return GOODIX_QTEE_ERR_IO;
	}

	/* Allow sensor power-up/reset stabilization & drain initial pre-init IRQ */
	usleep(10000);
	drain_fp_irqs(ctx->fp_fd);

	/*
	 * Drop any cached gf_fdt_base.so before Attempt 1 as well so
	 * gf_base_init_finished (0x30a24 -> 0x5e4e0) never pre-loads a stale
	 * or poisoned FDT baseline from a prior crash/session, and wait
	 * best-effort if KEY_POWER is currently held (no-op under sandbox).
	 */
	drop_stale_fdt_base(ctx->q, cfg.storage_dir);
	wait_power_key_released(GF_INIT_PWRKEY_WAIT_MAX_MS);

	bool cal_saved = false;
	int attempts_used = 1;
	pthread_mutex_lock(&ctx->io_lock);
	int rc = ta_init_sequence(ctx, cfg.group_id, &cal_saved);
	pthread_mutex_unlock(&ctx->io_lock);
	if (rc != GOODIX_QTEE_OK &&
	    !(rc == GOODIX_QTEE_ERR_BUSY && !cal_saved && ctx->last_ta_errno == GF_ERROR_INVALID_BASE) &&
	    !ctx->q->app_loaded_by_us) {
		/*
		 * Self-heal: we attached via lookupTA to a pre-existing resident TA
		 * (e.g. from a crashed process or wedged OOM TA) whose init failed.
		 * Force OP_UNLOAD, reload a clean TA instance, reset the sensor, and
		 * retry ta_init_sequence() once.
		 */
		QTEE_LOG_ERR("init on pre-existing resident TA failed (rc=%d ta=%d [%s]); unloading and reloading fresh",
			     rc, ctx->last_ta_errno, goodix_qtee_ta_strerror(ctx->last_ta_errno));
		qtee_unload_ta(ctx->q);
		if (load_ta_from_dirs(ctx->q, cfg.ta_dir, cfg.ta_name) == 0) {
			if (ioctl(ctx->fp_fd, GF_IOC_RESET) == 0) {
				usleep(10000);
				drain_fp_irqs(ctx->fp_fd);
			}
			drop_stale_fdt_base(ctx->q, cfg.storage_dir);
			wait_power_key_released(GF_INIT_PWRKEY_WAIT_MAX_MS);
			pthread_mutex_lock(&ctx->io_lock);
			rc = ta_init_sequence(ctx, cfg.group_id, &cal_saved);
			pthread_mutex_unlock(&ctx->io_lock);
		}
	}

	/*
	 * Cold-start obstructed-calibration guard (Layer 2):
	 * If GF_CMD_INIT_FINISHED succeeded without clean calibration (finger
	 * on sensor or KEY_POWER held), drop the poisoned baseline, cleanly
	 * unload + reload the TA, wait 250ms for finger lift, reset the sensor,
	 * and retry up to GF_INIT_CAL_MAX_ATTEMPTS.
	 */
	for (int attempt = 1;
	     rc == GOODIX_QTEE_ERR_BUSY && !cal_saved &&
	     ctx->last_ta_errno == GF_ERROR_INVALID_BASE &&
	     attempt < GF_INIT_CAL_MAX_ATTEMPTS;
	     attempt++) {
		QTEE_LOG_ERR("GF_CMD_INIT_FINISHED did not save clean calibration (finger/KEY_POWER on sensor?); "
			     "retrying (%d/%d) after 250ms",
			     attempt + 1, GF_INIT_CAL_MAX_ATTEMPTS);
		drop_stale_fdt_base(ctx->q, cfg.storage_dir);
		pthread_mutex_lock(&ctx->io_lock);
		memset(ctx->cmd_shm.addr, 0, 0x80);
		(void)gf_send_cmd_locked(ctx, GF_TARGET_CORE, GF_CMD_EXIT, 0x6c, false);
		pthread_mutex_unlock(&ctx->io_lock);
		qtee_unload_ta(ctx->q);

		usleep(GF_INIT_CAL_RETRY_DELAY_US);
		wait_power_key_released(GF_INIT_PWRKEY_WAIT_MAX_MS);

		if (load_ta_from_dirs(ctx->q, cfg.ta_dir, cfg.ta_name) != 0) {
			QTEE_LOG_ERR("failed to reload TA '%s' during calibration retry", cfg.ta_name);
			rc = GOODIX_QTEE_ERR_TEE;
			break;
		}
		if (ioctl(ctx->fp_fd, GF_IOC_RESET) == 0) {
			usleep(10000);
			drain_fp_irqs(ctx->fp_fd);
		}
		attempts_used = attempt + 1;
		pthread_mutex_lock(&ctx->io_lock);
		rc = ta_init_sequence(ctx, cfg.group_id, &cal_saved);
		pthread_mutex_unlock(&ctx->io_lock);
	}

	if (rc == GOODIX_QTEE_ERR_BUSY && !cal_saved &&
	    ctx->last_ta_errno == GF_ERROR_INVALID_BASE) {
		QTEE_LOG_ERR("sensor calibration still obstructed after %d attempts; "
			     "dropping poisoned gf_fdt_base.so and aborting open",
			     GF_INIT_CAL_MAX_ATTEMPTS);
		drop_stale_fdt_base(ctx->q, cfg.storage_dir);
		pthread_mutex_lock(&ctx->io_lock);
		memset(ctx->cmd_shm.addr, 0, 0x80);
		(void)gf_send_cmd_locked(ctx, GF_TARGET_CORE, GF_CMD_EXIT, 0x6c, false);
		pthread_mutex_unlock(&ctx->io_lock);
	}

	if (rc != GOODIX_QTEE_OK) {
		goodix_qtee_close(ctx);
		return rc;
	}

	if (attempts_used > 1) {
		QTEE_LOG_ERR("sensor calibration succeeded on attempt %d/%d",
			     attempts_used, GF_INIT_CAL_MAX_ATTEMPTS);
	}

	QTEE_LOG_DBG(ctx->q, "open complete (cal_saved=%d listener calls: fs=%u gpfs=%u time=%u rpmb=%u)",
		     cal_saved ? 1 : 0,
		     atomic_load(&ctx->q->fs_calls),
		     atomic_load(&ctx->q->gpfs_calls),
		     atomic_load(&ctx->q->time_calls),
		     atomic_load(&ctx->q->rpmb_calls));

	*out = ctx;
	return GOODIX_QTEE_OK;
}

static int gf_resume_active_locked(goodix_qtee_t *ctx)
{
	if (!ctx || !ctx->ta_initialized || !ctx->q || !ctx->cmd_shm.addr || ctx->fp_fd < 0)
		return GOODIX_QTEE_ERR_IO;

	(void)goodix_qtee_reset_cancel(ctx);

	if (ctx->irq_disabled) {
		if (ioctl(ctx->fp_fd, GF_IOC_ENABLE_IRQ) < 0) {
			QTEE_LOG_ERR("GF_IOC_ENABLE_IRQ failed: %s", strerror(errno));
			return GOODIX_QTEE_ERR_IO;
		}
		ctx->irq_disabled = false;
	}

	/*
	 * g_screen_status remains 1 across suspend_idle() (which never issues
	 * GF_CMD_SCREEN_OFF), so a single GF_CMD_ENABLE_FINGERPRINT_MODULE(1)
	 * wakes the TA and verifies IPC liveness in one QTEE roundtrip (<20ms).
	 */
	uint8_t *buf = (uint8_t *)ctx->cmd_shm.addr;
	memset(buf, 0, 0x80);
	buf[0x6c] = 1;
	int rc = gf_send_cmd_locked(ctx, GF_TARGET_CORE, GF_CMD_ENABLE_FINGERPRINT_MODULE, 0x70, true);
	if (rc != GOODIX_QTEE_OK)
		return rc;

	rc = gf_service_pending_irqs_locked(ctx);
	if (rc != GOODIX_QTEE_OK)
		return rc;

	ctx->suspended_idle = false;
	return GOODIX_QTEE_OK;
}

int goodix_qtee_suspend_idle(goodix_qtee_t *ctx)
{
	if (!ctx)
		return GOODIX_QTEE_ERR_INVAL;

	pthread_mutex_lock(&ctx->io_lock);
	if (!ctx->ta_initialized || !ctx->q || !ctx->cmd_shm.addr || ctx->fp_fd < 0) {
		pthread_mutex_unlock(&ctx->io_lock);
		return GOODIX_QTEE_ERR_IO;
	}
	if (ctx->suspended_idle) {
		pthread_mutex_unlock(&ctx->io_lock);
		return GOODIX_QTEE_OK;
	}

	/* Flush deferred AUTHENTICATE_FINISH so adaptive learning saves right after unlock */
	gf_flush_pending_auth_finish_locked(ctx, true);

	int rc = gf_service_pending_irqs_locked(ctx);
	if (rc != GOODIX_QTEE_OK) {
		pthread_mutex_unlock(&ctx->io_lock);
		return rc;
	}

	/* Cancel any active auth/enroll op so priority-0 OPERATION_NONE (GF_MODE_SLEEP) takes effect */
	uint8_t *buf = (uint8_t *)ctx->cmd_shm.addr;
	memset(buf, 0, 0x1000);
	rc = gf_send_cmd_locked(ctx, GF_TARGET_CORE, GF_CMD_CANCEL, 0x1000, true);
	if (rc == GOODIX_QTEE_ERR_TEE || rc == GOODIX_QTEE_ERR_IO || rc == GOODIX_QTEE_ERR_HW_BROKEN) {
		pthread_mutex_unlock(&ctx->io_lock);
		return rc;
	}

	/* GF_CMD_ENABLE_FINGERPRINT_MODULE(0) -> OPERATION_NONE (52) -> GF_MODE_SLEEP (2) */
	memset(buf, 0, 0x80);
	buf[0x6c] = 0;
	rc = gf_send_cmd_locked(ctx, GF_TARGET_CORE, GF_CMD_ENABLE_FINGERPRINT_MODULE, 0x70, true);
	if (rc != GOODIX_QTEE_OK) {
		pthread_mutex_unlock(&ctx->io_lock);
		return rc;
	}

	/* Service any trailing IRQ that fired before SLEEP settled */
	(void)gf_service_pending_irqs_locked(ctx);

	if (!ctx->irq_disabled) {
		if (ioctl(ctx->fp_fd, GF_IOC_DISABLE_IRQ) < 0) {
			QTEE_LOG_ERR("GF_IOC_DISABLE_IRQ failed: %s", strerror(errno));
			pthread_mutex_unlock(&ctx->io_lock);
			return GOODIX_QTEE_ERR_IO;
		}
		ctx->irq_disabled = true;
		drain_fp_irqs(ctx->fp_fd);
	}

	ctx->suspended_idle = true;
	QTEE_LOG_DBG(ctx->q, "suspended sensor/TA to low-power idle (IRQ disabled)");
	pthread_mutex_unlock(&ctx->io_lock);
	return GOODIX_QTEE_OK;
}

int goodix_qtee_resume_active(goodix_qtee_t *ctx)
{
	if (!ctx)
		return GOODIX_QTEE_ERR_INVAL;

	pthread_mutex_lock(&ctx->io_lock);
	int rc = gf_resume_active_locked(ctx);
	if (rc == GOODIX_QTEE_OK)
		QTEE_LOG_DBG(ctx->q, "resumed sensor/TA to active mode (IRQ enabled)");
	pthread_mutex_unlock(&ctx->io_lock);
	return rc;
}

void goodix_qtee_close(goodix_qtee_t *ctx)
{
	if (!ctx)
		return;

	if (ctx->ta_initialized && ctx->q && ctx->cmd_shm.addr) {
		pthread_mutex_lock(&ctx->io_lock);
		gf_flush_pending_auth_finish_locked(ctx, false);
		memset(ctx->cmd_shm.addr, 0, 0x80);
		(void)gf_send_cmd_locked(ctx, GF_TARGET_CORE, GF_CMD_EXIT, 0x6c, false);
		pthread_mutex_unlock(&ctx->io_lock);
	}

	if (ctx->q) {
		if (ctx->debug) {
			QTEE_LOG_DBG(ctx->q, "closing (total listener calls: fs=%u gpfs=%u time=%u rpmb=%u)",
				     atomic_load(&ctx->q->fs_calls),
				     atomic_load(&ctx->q->gpfs_calls),
				     atomic_load(&ctx->q->time_calls),
				     atomic_load(&ctx->q->rpmb_calls));
		}
		/* Unload TA before freeing cmd_shm; qtee_close joins worker threads before stopping listeners */
		qtee_unload_ta(ctx->q);
	}

	if (ctx->fp_fd >= 0) {
		close(ctx->fp_fd);
		ctx->fp_fd = -1;
	}

	qtee_shm_free(&ctx->cmd_shm);

	if (ctx->q) {
		qtee_close(ctx->q);
		ctx->q = NULL;
	}

	if (ctx->cancel_efd >= 0) {
		close(ctx->cancel_efd);
		ctx->cancel_efd = -1;
	}

	pthread_mutex_destroy(&ctx->io_lock);
	free(ctx);
}

int goodix_qtee_get_info(goodix_qtee_t *ctx, goodix_qtee_info_t *info)
{
	if (!ctx || !info)
		return GOODIX_QTEE_ERR_INVAL;
	*info = ctx->info;
	return GOODIX_QTEE_OK;
}

/* ============================================================================
 * Template Management (Enumerate / Remove)
 * ========================================================================== */

int goodix_qtee_enumerate(goodix_qtee_t *ctx,
			  goodix_qtee_template_t *out,
			  size_t max_count,
			  size_t *out_count)
{
	if (!ctx || !out_count)
		return GOODIX_QTEE_ERR_INVAL;
	*out_count = 0;

	pthread_mutex_lock(&ctx->io_lock);
	if (ctx->suspended_idle) {
		int rrc = gf_resume_active_locked(ctx);
		if (rrc != GOODIX_QTEE_OK) {
			pthread_mutex_unlock(&ctx->io_lock);
			return rrc;
		}
	}
	gf_flush_pending_auth_finish_locked(ctx, true);
	uint8_t *buf = (uint8_t *)ctx->cmd_shm.addr;
	memset(buf, 0, 0xd0);
	int rc = gf_send_cmd_locked(ctx, GF_TARGET_CORE, GF_CMD_ENUMERATE, 0xc0, true);
	if (rc == GOODIX_QTEE_OK) {
		uint32_t declared = 0;
		memcpy(&declared, buf + 0x6c, sizeof(declared));
		uint32_t gids[GOODIX_QTEE_MAX_TEMPLATES];
		uint32_t fids[GOODIX_QTEE_MAX_TEMPLATES];
		memcpy(gids, buf + 0x70, sizeof(gids));
		memcpy(fids, buf + 0x98, sizeof(fids));

		/*
		 * Scan all slots for non-zero finger_id (matching Qualcomm HAL /
		 * wrobelda goodix-qsee) so sparse slots after deletion are never missed.
		 */
		size_t found = 0;
		for (size_t i = 0; i < GOODIX_QTEE_MAX_TEMPLATES; i++) {
			if (fids[i] == 0)
				continue;
			if (out && found < max_count) {
				out[found].group_id = gids[i];
				out[found].finger_id = fids[i];
			}
			found++;
		}
		if (declared != found) {
			QTEE_LOG_DBG(ctx->q, "enumerate count mismatch: declared=%u occupied=%zu",
				     declared, found);
		}
		*out_count = found;
	}
	pthread_mutex_unlock(&ctx->io_lock);
	return rc;
}

int goodix_qtee_remove(goodix_qtee_t *ctx, uint32_t group_id, uint32_t finger_id)
{
	if (!ctx || finger_id == 0)
		return GOODIX_QTEE_ERR_INVAL;

	pthread_mutex_lock(&ctx->io_lock);
	if (ctx->suspended_idle) {
		int rrc = gf_resume_active_locked(ctx);
		if (rrc != GOODIX_QTEE_OK) {
			pthread_mutex_unlock(&ctx->io_lock);
			return rrc;
		}
	}
	gf_flush_pending_auth_finish_locked(ctx, true);
	uint8_t *buf = (uint8_t *)ctx->cmd_shm.addr;
	memset(buf, 0, 0xe0);
	memcpy(buf + 0x6c, &group_id, sizeof(group_id));
	memcpy(buf + 0x70, &finger_id, sizeof(finger_id));
	int rc = gf_send_cmd_locked(ctx, GF_TARGET_CORE, GF_CMD_REMOVE, 0xd0, true);
	pthread_mutex_unlock(&ctx->io_lock);
	return rc;
}

int goodix_qtee_remove_all(goodix_qtee_t *ctx, uint32_t group_id)
{
	if (!ctx)
		return GOODIX_QTEE_ERR_INVAL;

	pthread_mutex_lock(&ctx->io_lock);
	if (ctx->suspended_idle) {
		int rrc = gf_resume_active_locked(ctx);
		if (rrc != GOODIX_QTEE_OK) {
			pthread_mutex_unlock(&ctx->io_lock);
			return rrc;
		}
	}
	gf_flush_pending_auth_finish_locked(ctx, true);
	uint8_t *buf = (uint8_t *)ctx->cmd_shm.addr;
	memset(buf, 0, 0xe0);
	uint32_t zero_fid = 0; /* finger_id == 0 deletes all templates in group_id */
	memcpy(buf + 0x6c, &group_id, sizeof(group_id));
	memcpy(buf + 0x70, &zero_fid, sizeof(zero_fid));
	int rc = gf_send_cmd_locked(ctx, GF_TARGET_CORE, GF_CMD_REMOVE, 0xd0, true);
	pthread_mutex_unlock(&ctx->io_lock);
	return rc;
}

/* ============================================================================
 * Cancellation
 * ========================================================================== */

int goodix_qtee_cancel(goodix_qtee_t *ctx)
{
	if (!ctx)
		return GOODIX_QTEE_ERR_INVAL;
	atomic_store(&ctx->cancelled, true);
	uint64_t one = 1;
	ssize_t w = write(ctx->cancel_efd, &one, sizeof(one));
	(void)w;
	return GOODIX_QTEE_OK;
}

int goodix_qtee_reset_cancel(goodix_qtee_t *ctx)
{
	if (!ctx)
		return GOODIX_QTEE_ERR_INVAL;
	atomic_store(&ctx->cancelled, false);
	uint64_t v = 0;
	while (read(ctx->cancel_efd, &v, sizeof(v)) == (ssize_t)sizeof(v))
		;
	return GOODIX_QTEE_OK;
}

/* ============================================================================
 * Enrollment Flow
 * ========================================================================== */

int goodix_qtee_enroll_start(goodix_qtee_t *ctx, uint32_t group_id)
{
	if (!ctx)
		return GOODIX_QTEE_ERR_INVAL;

	goodix_qtee_reset_cancel(ctx);

	pthread_mutex_lock(&ctx->io_lock);
	if (ctx->suspended_idle) {
		int rrc = gf_resume_active_locked(ctx);
		if (rrc != GOODIX_QTEE_OK) {
			pthread_mutex_unlock(&ctx->io_lock);
			return rrc;
		}
	}
	gf_flush_pending_auth_finish_locked(ctx, true);
	uint8_t *buf = (uint8_t *)ctx->cmd_shm.addr;

	/* 1. GF_CMD_PRE_ENROLL (1006) -> challenge @ +0x70 */
	memset(buf, 0, 0x80);
	int rc = gf_send_cmd_locked(ctx, GF_TARGET_CORE, GF_CMD_PRE_ENROLL, 0x78, true);
	if (rc != GOODIX_QTEE_OK) {
		pthread_mutex_unlock(&ctx->io_lock);
		return rc;
	}
	uint64_t challenge = 0;
	memcpy(&challenge, buf + 0x70, sizeof(challenge));

	/* 2. GF_CMD_ENROLL (1007) — HAT checks disabled via g_config[96]=0 */
	(void)gf_service_pending_irqs_locked(ctx);
	memset(buf, 0, 0xd0);
	memcpy(buf + 0x6c, &group_id, sizeof(group_id));
	buf[0x75] = 0; /* expected HAT version */
	buf[0x76] = 0; /* HAT version */
	memcpy(buf + 0x77, &challenge, sizeof(challenge));
	rc = gf_send_cmd_locked(ctx, GF_TARGET_CORE, GF_CMD_ENROLL, 0xc0, true);

	pthread_mutex_unlock(&ctx->io_lock);
	return rc;
}

int goodix_qtee_enroll_step(goodix_qtee_t *ctx,
			    int cancel_fd,
			    int timeout_ms,
			    goodix_qtee_enroll_event_t *ev)
{
	if (!ctx || !ev)
		return GOODIX_QTEE_ERR_INVAL;

	memset(ev, 0, sizeof(*ev));
	uint64_t deadline = (timeout_ms >= 0) ? (monotonic_ms() + (uint64_t)timeout_ms) : 0;

	for (;;) {
		int rem_ms = -1;
		if (timeout_ms >= 0) {
			uint64_t now = monotonic_ms();
			if (now >= deadline)
				return GOODIX_QTEE_ERR_TIMEOUT;
			rem_ms = (int)(deadline - now);
		}

		uint64_t irq_seq = 0;
		int wrc = wait_for_irq_event(ctx, cancel_fd, rem_ms, &irq_seq);
		if (wrc != GOODIX_QTEE_OK)
			return wrc;

		pthread_mutex_lock(&ctx->io_lock);
		uint8_t *buf = (uint8_t *)ctx->cmd_shm.addr;
		int rc = gf_run_irq_locked(ctx, true);
		if (rc == GOODIX_QTEE_ERR_CANCELLED ||
		    rc == GOODIX_QTEE_ERR_TEE ||
		    rc == GOODIX_QTEE_ERR_IO ||
		    rc == GOODIX_QTEE_ERR_NOMEM) {
			pthread_mutex_unlock(&ctx->io_lock);
			return rc;
		}

		gf_cmd_header_t hdr;
		memcpy(&hdr, buf, sizeof(hdr));
		uint32_t irq_type = 0, gid = 0, fid = 0, dup_fid = 0;
		uint16_t samples_rem = 0;
		uint8_t too_fast = buf[0x78];

		memcpy(&irq_type, buf + 0x6c, sizeof(irq_type));
		memcpy(&gid, buf + 0x80, sizeof(gid));
		memcpy(&fid, buf + 0x84, sizeof(fid));
		memcpy(&samples_rem, buf + 0x88, sizeof(samples_rem));
		memcpy(&dup_fid, buf + 0x8c, sizeof(dup_fid));
		int32_t ta_err = ctx->last_ta_errno;
		if (hdr.reset_flag == 1)
			gf_service_post_reset_irq_locked(ctx, 100);
		pthread_mutex_unlock(&ctx->io_lock);

		QTEE_LOG_DBG(ctx->q, "enroll IRQ seq=%llu irq_type=0x%x ta=%d rem=%u gid=%u fid=%u dup=%u fast=%u",
			     (unsigned long long)irq_seq, irq_type, ta_err,
			     samples_rem, gid, fid, dup_fid, too_fast);

		if (ta_err == GF_ERROR_DO_NOT_NOTIFY)
			continue;
		if (irq_type & (GF_IRQ_RESET_MASK | GF_IRQ_ESD_MASK))
			continue;
		/* Ignore pure FINGER_DOWN/FINGER_UP/FDT_REVERSE without image processing or error */
		if (!(irq_type & (GF_IRQ_IMAGE_MASK | GF_IRQ_ONE_FRAME_DONE_MASK)) &&
		    ta_err == GF_SUCCESS && !too_fast)
			continue;

		ev->irq_type = irq_type;
		ev->ta_errno = ta_err;
		ev->group_id = gid;
		ev->finger_id = fid;
		ev->dup_finger_id = dup_fid;
		ev->samples_remaining = samples_rem;

		if (ta_err == GF_ERROR_NO_SPACE || ta_err == GF_ERROR_REACH_FINGERS_UPLIMIT)
			return GOODIX_QTEE_ERR_NO_SPACE;
		if (ta_err == GF_ERROR_SENSOR_IS_BROKEN || ta_err == GF_ERROR_SENSOR_NOT_AVAILABLE)
			return GOODIX_QTEE_ERR_HW_BROKEN;
		if (ta_err == GF_ERROR_CANCELED)
			return GOODIX_QTEE_ERR_CANCELLED;

		if (ta_err == GF_ERROR_DUPLICATE_FINGER) {
			ev->duplicate = true;
			ev->retry = GOODIX_QTEE_RETRY_REMOVE_FINGER;
			return GOODIX_QTEE_OK;
		}

		if (ta_err == GF_SUCCESS && !too_fast) {
			/*
			 * Completion requires BOTH samples_remaining == 0 AND finger_id != 0
			 * (wrobelda docs/02-ta-protocol.md: TA can zero samples_remaining
			 * with fid == 0 if an enrollment is abandoned; SAVE(fid=0) fails).
			 */
			if (samples_rem == 0 && fid == 0) {
				ev->retry = GOODIX_QTEE_RETRY_GENERAL;
				return GOODIX_QTEE_OK;
			}
			ev->retry = GOODIX_QTEE_RETRY_NONE;
			ev->done = (samples_rem == 0 && fid != 0);
			return GOODIX_QTEE_OK;
		}

		goodix_qtee_retry_t retry = map_retry_code(ta_err, too_fast != 0);
		if (retry != GOODIX_QTEE_RETRY_NONE) {
			ev->retry = retry;
			return GOODIX_QTEE_OK;
		}

		/* Unmapped non-fatal enroll error -> report as general retry unless transport failed */
		if (rc == GOODIX_QTEE_ERR_TEE || rc == GOODIX_QTEE_ERR_IO)
			return rc;
		ev->retry = GOODIX_QTEE_RETRY_GENERAL;
		return GOODIX_QTEE_OK;
	}
}

int goodix_qtee_enroll_save(goodix_qtee_t *ctx, uint32_t group_id, uint32_t finger_id)
{
	if (!ctx)
		return GOODIX_QTEE_ERR_INVAL;

	pthread_mutex_lock(&ctx->io_lock);
	uint8_t *buf = (uint8_t *)ctx->cmd_shm.addr;

	memset(buf, 0, 0x80);
	memcpy(buf + 0x6c, &group_id, sizeof(group_id));
	memcpy(buf + 0x70, &finger_id, sizeof(finger_id));
	int rc = gf_send_cmd_locked(ctx, GF_TARGET_CORE, GF_CMD_SAVE, 0x78, true);
	int32_t save_ta_err = ctx->last_ta_errno;

	memset(buf, 0, 0x80);
	(void)gf_send_cmd_locked(ctx, GF_TARGET_CORE, GF_CMD_POST_ENROLL, 0x6c, true);
	if (rc != GOODIX_QTEE_OK)
		ctx->last_ta_errno = save_ta_err;
	pthread_mutex_unlock(&ctx->io_lock);
	return rc;
}

int goodix_qtee_enroll_cancel(goodix_qtee_t *ctx)
{
	if (!ctx)
		return GOODIX_QTEE_ERR_INVAL;

	pthread_mutex_lock(&ctx->io_lock);
	gf_flush_pending_auth_finish_locked(ctx, true);
	uint8_t *buf = (uint8_t *)ctx->cmd_shm.addr;

	memset(buf, 0, 0x80);
	int rc = gf_send_cmd_locked(ctx, GF_TARGET_CORE, GF_CMD_CANCEL, 0x70, true);

	memset(buf, 0, 0x80);
	(void)gf_send_cmd_locked(ctx, GF_TARGET_CORE, GF_CMD_POST_ENROLL, 0x6c, true);
	pthread_mutex_unlock(&ctx->io_lock);
	return rc;
}

/* ============================================================================
 * Authentication Flow
 * ========================================================================== */

int goodix_qtee_auth_start(goodix_qtee_t *ctx, uint32_t group_id, uint64_t operation_id)
{
	if (!ctx)
		return GOODIX_QTEE_ERR_INVAL;

	goodix_qtee_reset_cancel(ctx);

	pthread_mutex_lock(&ctx->io_lock);
	if (ctx->suspended_idle) {
		int rrc = gf_resume_active_locked(ctx);
		if (rrc != GOODIX_QTEE_OK) {
			pthread_mutex_unlock(&ctx->io_lock);
			return rrc;
		}
	}
	gf_flush_pending_auth_finish_locked(ctx, true);
	(void)gf_service_pending_irqs_locked(ctx);

	ctx->auth_group_id = group_id;
	ctx->auth_op_id = operation_id;
	int rc = gf_send_authenticate_locked(ctx, group_id, operation_id);
	if (rc == GOODIX_QTEE_OK) {
		gf_cmd_header_t hdr;
		memcpy(&hdr, ctx->cmd_shm.addr, sizeof(hdr));
		if (hdr.reset_flag == 1) {
			bool serviced = gf_service_post_reset_irq_locked(ctx, 150);
			memcpy(&hdr, ctx->cmd_shm.addr, sizeof(hdr));
			QTEE_LOG_ERR("auth_start GF_CMD_AUTHENTICATE requested reset (serviced=%d mode=%u op=%u ta=%d)",
				     serviced ? 1 : 0, hdr.mode, hdr.operation, ctx->last_ta_errno);
		}
		if (!gf_is_auth_op(hdr.operation) || hdr.mode != GF_MODE_IMAGE) {
			QTEE_LOG_ERR("auth_start left unexpected state (mode=%u op=%u rst=%u ta=%d); re-arming once",
				     hdr.mode, hdr.operation, hdr.reset_flag, ctx->last_ta_errno);
			rc = gf_rearm_authenticate_locked(ctx);
		}
	}
	pthread_mutex_unlock(&ctx->io_lock);
	return rc;
}

int goodix_qtee_auth_wait(goodix_qtee_t *ctx,
			  int cancel_fd,
			  int timeout_ms,
			  goodix_qtee_auth_result_t *res)
{
	if (!ctx || !res)
		return GOODIX_QTEE_ERR_INVAL;

	memset(res, 0, sizeof(*res));
	uint64_t deadline = (timeout_ms >= 0) ? (monotonic_ms() + (uint64_t)timeout_ms) : 0;
	bool saw_finger_down = false;
	int rearm_count = 0;

	for (;;) {
		int rem_ms = -1;
		if (timeout_ms >= 0) {
			uint64_t now = monotonic_ms();
			if (now >= deadline)
				return GOODIX_QTEE_ERR_TIMEOUT;
			rem_ms = (int)(deadline - now);
		}

		uint64_t irq_seq = 0;
		int wrc = wait_for_irq_event(ctx, cancel_fd, rem_ms, &irq_seq);
		if (wrc != GOODIX_QTEE_OK)
			return wrc;

		pthread_mutex_lock(&ctx->io_lock);
		uint8_t *buf = (uint8_t *)ctx->cmd_shm.addr;
		uint32_t cal_before = atomic_load(&ctx->q->cal_save_count);
		int rc = gf_run_irq_locked(ctx, true);
		uint32_t cal_delta = atomic_load(&ctx->q->cal_save_count) - cal_before;
		if (rc == GOODIX_QTEE_ERR_CANCELLED ||
		    rc == GOODIX_QTEE_ERR_TEE ||
		    rc == GOODIX_QTEE_ERR_IO ||
		    rc == GOODIX_QTEE_ERR_NOMEM) {
			pthread_mutex_unlock(&ctx->io_lock);
			return rc;
		}

		gf_cmd_header_t hdr;
		memcpy(&hdr, buf, sizeof(hdr));
		uint32_t irq_type = 0, gid = 0, fid = 0;
		uint8_t too_fast = buf[0x78];
		memcpy(&irq_type, buf + 0x6c, sizeof(irq_type));
		memcpy(&gid, buf + 0x80, sizeof(gid));
		memcpy(&fid, buf + 0x84, sizeof(fid));
		int32_t ta_err = ctx->last_ta_errno;

		QTEE_LOG_DBG(ctx->q,
			     "auth IRQ seq=%llu irq_type=0x%x ta=%d mode=%u op=%u rst=%u cal_delta=%u gid=%u fid=%u fast=%u",
			     (unsigned long long)irq_seq, irq_type, ta_err,
			     hdr.mode, hdr.operation, hdr.reset_flag, cal_delta,
			     gid, fid, too_fast);

		if (irq_type & GF_IRQ_FINGER_DOWN_MASK)
			saw_finger_down = true;

		/*
		 * Multi-frame auth retry (verified in goodixfp64 gf_irq_authenticate
		 * @ 0x52880..0x52ab4 and gf_irq @ 0x52c50..0x52d98):
		 * When fail_count < max_retry, TA returns GF_ERROR_MATCH_FAIL_AND_RETRY
		 * (1064) with *need_switch_mode = 0 and suspend_data_sampling_flag = 1
		 * (cur_chip_state stays 2 = IMAGE with reg 0x0054 paused and GPIO 147
		 * LOW), so NO further hardware IRQ can fire. Never return to poll() on
		 * 1064: drive subsequent frames directly via GF_CMD_IRQ with
		 * step = GF_IRQ_STEP_POLLING_IMAGE (2) (which runs
		 * gf_hw_data_sample_resume() @ 0x5e240) until match (0), finger lift
		 * or max_retry (1006 = NOT_MATCH), TOO_FAST (1094), reset, cancel, or
		 * the safety cap.
		 */
		int match_retries = 0;
		while (ta_err == GF_ERROR_MATCH_FAIL_AND_RETRY && hdr.reset_flag != 1) {
			if (gf_is_cancelled(ctx, cancel_fd)) {
				pthread_mutex_unlock(&ctx->io_lock);
				return GOODIX_QTEE_ERR_CANCELLED;
			}
			if (timeout_ms >= 0 && monotonic_ms() >= deadline) {
				pthread_mutex_unlock(&ctx->io_lock);
				return GOODIX_QTEE_ERR_TIMEOUT;
			}
			if (match_retries >= GF_AUTH_MAX_MATCH_RETRIES) {
				QTEE_LOG_ERR("auth MATCH_FAIL_AND_RETRY cap (%d) reached (seq=%llu irq=0x%x mode=%u op=%u); returning NOT_MATCH",
					     GF_AUTH_MAX_MATCH_RETRIES,
					     (unsigned long long)irq_seq, irq_type,
					     hdr.mode, hdr.operation);
				pthread_mutex_unlock(&ctx->io_lock);
				res->irq_type = irq_type;
				res->ta_errno = GF_ERROR_NOT_MATCH;
				res->matched = false;
				res->retry = GOODIX_QTEE_RETRY_NONE;
				return GOODIX_QTEE_OK;
			}

			match_retries++;
			uint32_t rcal_before = atomic_load(&ctx->q->cal_save_count);
			rc = gf_run_irq_from_step_locked(ctx, GF_IRQ_STEP_POLLING_IMAGE, true);
			cal_delta += atomic_load(&ctx->q->cal_save_count) - rcal_before;
			if (rc == GOODIX_QTEE_ERR_CANCELLED ||
			    rc == GOODIX_QTEE_ERR_TEE ||
			    rc == GOODIX_QTEE_ERR_IO ||
			    rc == GOODIX_QTEE_ERR_NOMEM) {
				pthread_mutex_unlock(&ctx->io_lock);
				return rc;
			}

			memcpy(&hdr, buf, sizeof(hdr));
			too_fast = buf[0x78];
			memcpy(&irq_type, buf + 0x6c, sizeof(irq_type));
			memcpy(&gid, buf + 0x80, sizeof(gid));
			memcpy(&fid, buf + 0x84, sizeof(fid));
			ta_err = ctx->last_ta_errno;

			QTEE_LOG_DBG(ctx->q,
				     "auth retry %d/%d seq=%llu irq_type=0x%x ta=%d mode=%u op=%u rst=%u cal_delta=%u gid=%u fid=%u fast=%u",
				     match_retries, GF_AUTH_MAX_MATCH_RETRIES,
				     (unsigned long long)irq_seq, irq_type, ta_err,
				     hdr.mode, hdr.operation, hdr.reset_flag, cal_delta,
				     gid, fid, too_fast);
		}
		if (match_retries > 0) {
			QTEE_LOG_ERR("auth MATCH_FAIL_AND_RETRY resolved after %d retries (seq=%llu irq=0x%x ta=%d mode=%u op=%u rst=%u gid=%u fid=%u fast=%u)",
				     match_retries, (unsigned long long)irq_seq, irq_type,
				     ta_err, hdr.mode, hdr.operation, hdr.reset_flag,
				     gid, fid, too_fast);
		}

		bool did_reset = (hdr.reset_flag == 1);
		if (did_reset) {
			(void)gf_service_post_reset_irq_locked(ctx, 150);
			memcpy(&hdr, buf, sizeof(hdr));
		}

		bool has_image = (irq_type & (GF_IRQ_IMAGE_MASK | GF_IRQ_ONE_FRAME_DONE_MASK)) != 0;
		if (irq_type & GF_IRQ_FINGER_DOWN_MASK)
			saw_finger_down = true;

		bool auth_hdr_ok = gf_is_auth_op(hdr.operation) && (hdr.mode == GF_MODE_IMAGE);
		bool fdt_reverse = (irq_type & GF_IRQ_FDT_REVERSE_MASK) && !has_image;
		bool reset_or_esd = did_reset || ((irq_type & (GF_IRQ_RESET_MASK | GF_IRQ_ESD_MASK)) != 0);
		bool stripped_zero = (irq_type == 0U && ta_err == GF_SUCCESS && !too_fast);
		bool unexpected_up = (!has_image && (irq_type & GF_IRQ_FINGER_UP_MASK) &&
				      !saw_finger_down && match_retries == 0 &&
				      ta_err == GF_SUCCESS && !too_fast);
		bool mid_auth_cal = (!has_image && cal_delta > 0U && match_retries == 0 &&
				     ta_err == GF_SUCCESS && !too_fast);

		/*
		 * Trap-escape & recovery handler:
		 *  - FDT_REVERSE (0x4000), stripped irq_type==0 (0x6b1a4 <3s FINGER_UP
		 *    strip that returns chip to cur_chip_state=4 FDT_UP), mid-auth
		 *    gf_calibration.so rewrite (base_update_all(0) without image), or
		 *    FINGER_UP without prior FINGER_DOWN can trap the Milan hardware in
		 *    cur_chip_state=4 (FDT_UP) or 5 (IDLE) while hdr.operation stays
		 *    GF_OP_AUTH_IMAGE.
		 *  - Force a real CANCEL (SLEEP) -> AUTHENTICATE (FDT_DOWN) cycle on
		 *    any trap signature or mode/op drop (bounded by GF_AUTH_MAX_REARMS).
		 */
		if (ta_err == GF_ERROR_DO_NOT_NOTIFY || reset_or_esd || fdt_reverse ||
		    stripped_zero || unexpected_up || mid_auth_cal) {
			bool need_rearm = fdt_reverse || stripped_zero || unexpected_up ||
					  mid_auth_cal || !auth_hdr_ok;
			QTEE_LOG_ERR("auth anomalous IRQ seq=%llu irq=0x%x ta=%d mode=%u op=%u rst=%u cal_delta=%u saw_down=%d rearm=%d/%d%s",
				     (unsigned long long)irq_seq, irq_type, ta_err,
				     hdr.mode, hdr.operation, did_reset ? 1U : hdr.reset_flag,
				     cal_delta, saw_finger_down ? 1 : 0,
				     rearm_count, GF_AUTH_MAX_REARMS,
				     need_rearm ? " -> rearming" : "");

			if (need_rearm) {
				if (rearm_count >= GF_AUTH_MAX_REARMS) {
					QTEE_LOG_ERR("auth re-arm limit (%d) exceeded; aborting wait",
						     GF_AUTH_MAX_REARMS);
					pthread_mutex_unlock(&ctx->io_lock);
					return GOODIX_QTEE_ERR_HW_BROKEN;
				}
				rearm_count++;
				int rrc = gf_rearm_authenticate_locked(ctx);
				if (rrc != GOODIX_QTEE_OK) {
					QTEE_LOG_ERR("auth re-arm (%d/%d) failed: %s (ta=%d [%s])",
						     rearm_count, GF_AUTH_MAX_REARMS,
						     goodix_qtee_strerror(rrc), ctx->last_ta_errno,
						     goodix_qtee_ta_strerror(ctx->last_ta_errno));
					pthread_mutex_unlock(&ctx->io_lock);
					return rrc;
				}
				saw_finger_down = false;
			}
			pthread_mutex_unlock(&ctx->io_lock);
			continue;
		}

		if (!has_image && ta_err == GF_SUCCESS && !too_fast) {
			if ((irq_type & GF_IRQ_FINGER_UP_MASK) && match_retries > 0) {
				pthread_mutex_unlock(&ctx->io_lock);
				res->irq_type = irq_type;
				res->ta_errno = GF_ERROR_NOT_MATCH;
				res->matched = false;
				res->retry = GOODIX_QTEE_RETRY_NONE;
				return GOODIX_QTEE_OK;
			}
			if (irq_type & GF_IRQ_FINGER_UP_MASK)
				saw_finger_down = false;
			if (!auth_hdr_ok) {
				QTEE_LOG_ERR("auth non-image IRQ dropped mode (seq=%llu irq=0x%x mode=%u op=%u saw_down=%d rearm=%d/%d)",
					     (unsigned long long)irq_seq, irq_type,
					     hdr.mode, hdr.operation, saw_finger_down ? 1 : 0,
					     rearm_count, GF_AUTH_MAX_REARMS);
				if (rearm_count >= GF_AUTH_MAX_REARMS) {
					pthread_mutex_unlock(&ctx->io_lock);
					return GOODIX_QTEE_ERR_HW_BROKEN;
				}
				rearm_count++;
				int rrc = gf_rearm_authenticate_locked(ctx);
				if (rrc != GOODIX_QTEE_OK) {
					pthread_mutex_unlock(&ctx->io_lock);
					return rrc;
				}
				saw_finger_down = false;
			} else {
				QTEE_LOG_ERR("auth non-image IRQ continuing (seq=%llu irq=0x%x mode=%u op=%u saw_down=%d)",
					     (unsigned long long)irq_seq, irq_type,
					     hdr.mode, hdr.operation, saw_finger_down ? 1 : 0);
			}
			pthread_mutex_unlock(&ctx->io_lock);
			continue;
		}

		res->irq_type = irq_type;
		res->ta_errno = ta_err;
		res->group_id = gid;
		res->finger_id = fid;

		if (ta_err == GF_SUCCESS && !too_fast && fid != 0) {
			/*
			 * Defer GF_CMD_AUTHENTICATE_FINISH (1086) — which runs adaptive
			 * feature study and may trigger GPFS atomic template writes with
			 * up to 6x UFS fsync() — off the match critical path. It is
			 * flushed by gf_flush_pending_auth_finish_locked() on close(),
			 * auth_cancel(), or before the next TA operation.
			 * GF_CMD_UPDATE_STITCH (1085) is omitted: verified no-op stub
			 * (gf_algo_update_stitch @ 0x1e7f0 returns 0).
			 */
			ctx->pending_auth_finish = true;
			ctx->pending_auth_gid = gid;
			ctx->pending_auth_fid = fid;

			pthread_mutex_unlock(&ctx->io_lock);
			res->matched = true;
			res->retry = GOODIX_QTEE_RETRY_NONE;
			return GOODIX_QTEE_OK;
		}

		pthread_mutex_unlock(&ctx->io_lock);

		if (ta_err == GF_ERROR_TEMPORARY_LOCKOUT || ta_err == GF_ERROR_PERMANENT_LOCKOUT)
			return GOODIX_QTEE_ERR_LOCKOUT;
		if (ta_err == GF_ERROR_SENSOR_IS_BROKEN || ta_err == GF_ERROR_SENSOR_NOT_AVAILABLE)
			return GOODIX_QTEE_ERR_HW_BROKEN;
		if (ta_err == GF_ERROR_CANCELED)
			return GOODIX_QTEE_ERR_CANCELLED;

		if (ta_err == GF_ERROR_NOT_MATCH) {
			res->matched = false;
			res->retry = GOODIX_QTEE_RETRY_NONE;
			return GOODIX_QTEE_OK;
		}

		goodix_qtee_retry_t retry = map_retry_code(ta_err, too_fast != 0);
		if (retry != GOODIX_QTEE_RETRY_NONE) {
			res->matched = false;
			res->retry = retry;
			return GOODIX_QTEE_OK;
		}

		if (rc == GOODIX_QTEE_ERR_TEE || rc == GOODIX_QTEE_ERR_IO)
			return rc;

		res->matched = false;
		res->retry = GOODIX_QTEE_RETRY_GENERAL;
		return GOODIX_QTEE_OK;
	}
}

int goodix_qtee_auth_cancel(goodix_qtee_t *ctx)
{
	if (!ctx)
		return GOODIX_QTEE_ERR_INVAL;

	pthread_mutex_lock(&ctx->io_lock);
	gf_flush_pending_auth_finish_locked(ctx, true);
	(void)gf_service_pending_irqs_locked(ctx);
	uint8_t *buf = (uint8_t *)ctx->cmd_shm.addr;

	memset(buf, 0, 0x1000);
	int rc = gf_send_cmd_locked(ctx, GF_TARGET_CORE, GF_CMD_CANCEL, 0x1000, true);
	pthread_mutex_unlock(&ctx->io_lock);
	return rc;
}

int goodix_qtee_get_irq_fd(const goodix_qtee_t *ctx)
{
	return ctx ? ctx->fp_fd : -1;
}

int goodix_qtee_service_pending_irqs(goodix_qtee_t *ctx)
{
	if (!ctx)
		return GOODIX_QTEE_ERR_INVAL;

	pthread_mutex_lock(&ctx->io_lock);
	int rc = gf_service_pending_irqs_locked(ctx);
	pthread_mutex_unlock(&ctx->io_lock);
	return rc;
}

/* ============================================================================
 * Bring-up Smoke Test & Diagnostics
 * ========================================================================== */

int goodix_qtee_test_irq_reset(goodix_qtee_t *ctx, uint32_t *out_irq_type)
{
	if (!ctx)
		return GOODIX_QTEE_ERR_INVAL;
	if (out_irq_type)
		*out_irq_type = 0;

	pthread_mutex_lock(&ctx->io_lock);
	if (ctx->suspended_idle) {
		int rrc = gf_resume_active_locked(ctx);
		if (rrc != GOODIX_QTEE_OK) {
			pthread_mutex_unlock(&ctx->io_lock);
			return rrc;
		}
	}
	gf_flush_pending_auth_finish_locked(ctx, false);
	pthread_mutex_unlock(&ctx->io_lock);

	goodix_qtee_reset_cancel(ctx);
	drain_fp_irqs(ctx->fp_fd);

	if (ioctl(ctx->fp_fd, GF_IOC_RESET) < 0) {
		QTEE_LOG_ERR("GF_IOC_RESET failed: %s", strerror(errno));
		return GOODIX_QTEE_ERR_IO;
	}

	uint64_t seq = 0;
	int wrc = wait_for_irq_event(ctx, -1, 2000, &seq);
	if (wrc != GOODIX_QTEE_OK) {
		QTEE_LOG_ERR("timeout waiting for post-reset IRQ on /dev/goodix_fp");
		return wrc;
	}

	pthread_mutex_lock(&ctx->io_lock);
	uint8_t *buf = (uint8_t *)ctx->cmd_shm.addr;
	int rc = gf_run_irq_locked(ctx, false);
	uint32_t irq_type = 0;
	memcpy(&irq_type, buf + 0x6c, sizeof(irq_type));
	pthread_mutex_unlock(&ctx->io_lock);

	if (out_irq_type)
		*out_irq_type = irq_type;
	QTEE_LOG_DBG(ctx->q, "test_irq_reset: seq=%llu irq_type=0x%08x rc=%d ta=%d",
		     (unsigned long long)seq, irq_type, rc, ctx->last_ta_errno);
	return rc;
}

int32_t goodix_qtee_get_last_ta_errno(const goodix_qtee_t *ctx)
{
	return ctx ? ctx->last_ta_errno : 0;
}

const char *goodix_qtee_strerror(int status)
{
	switch (status) {
	case GOODIX_QTEE_OK:            return "OK";
	case GOODIX_QTEE_ERR_IO:        return "Device I/O error";
	case GOODIX_QTEE_ERR_TEE:       return "QTEE transport error";
	case GOODIX_QTEE_ERR_NOMEM:     return "Out of memory";
	case GOODIX_QTEE_ERR_INVAL:     return "Invalid parameter";
	case GOODIX_QTEE_ERR_CANCELLED: return "Cancelled";
	case GOODIX_QTEE_ERR_TIMEOUT:   return "Timed out";
	case GOODIX_QTEE_ERR_BUSY:      return "Sensor busy";
	case GOODIX_QTEE_ERR_TA:        return "Goodix TA error";
	case GOODIX_QTEE_ERR_NO_SPACE:  return "Template storage full";
	case GOODIX_QTEE_ERR_NOT_FOUND: return "Template not found";
	case GOODIX_QTEE_ERR_HW_BROKEN: return "Sensor unavailable or broken";
	case GOODIX_QTEE_ERR_LOCKOUT:   return "Lockout active";
	default:                        return "Unknown error";
	}
}

const char *goodix_qtee_ta_strerror(int32_t ta_errno)
{
	switch (ta_errno) {
	case GF_SUCCESS:                               return "GF_SUCCESS";
	case GF_ERROR_OUT_OF_MEMORY:                   return "GF_ERROR_OUT_OF_MEMORY";
	case GF_ERROR_OPEN_TA_FAILED:                  return "GF_ERROR_OPEN_TA_FAILED";
	case GF_ERROR_BAD_PARAMS:                      return "GF_ERROR_BAD_PARAMS";
	case GF_ERROR_NO_SPACE:                        return "GF_ERROR_NO_SPACE";
	case GF_ERROR_REACH_FINGERS_UPLIMIT:           return "GF_ERROR_REACH_FINGERS_UPLIMIT";
	case GF_ERROR_NOT_MATCH:                       return "GF_ERROR_NOT_MATCH";
	case GF_ERROR_CANCELED:                        return "GF_ERROR_CANCELED";
	case GF_ERROR_TIMEOUT:                         return "GF_ERROR_TIMEOUT";
	case GF_ERROR_PREPROCESS_FAILED:               return "GF_ERROR_PREPROCESS_FAILED";
	case GF_ERROR_GENERIC:                         return "GF_ERROR_GENERIC";
	case GF_ERROR_ACQUIRED_PARTIAL:                return "GF_ERROR_ACQUIRED_PARTIAL";
	case GF_ERROR_ACQUIRED_IMAGER_DIRTY:           return "GF_ERROR_ACQUIRED_IMAGER_DIRTY";
	case GF_ERROR_DUPLICATE_FINGER:                return "GF_ERROR_DUPLICATE_FINGER";
	case GF_ERROR_SPI_TRANSFER_ERROR:              return "GF_ERROR_SPI_TRANSFER_ERROR";
	case GF_ERROR_SPI_GENERAL_ERROR:               return "GF_ERROR_SPI_GENERAL_ERROR";
	case GF_ERROR_FP_BUSY:                         return "GF_ERROR_FP_BUSY";
	case GF_ERROR_OPEN_SECURE_OBJECT_FAILED:       return "GF_ERROR_OPEN_SECURE_OBJECT_FAILED";
	case GF_ERROR_CHIP_ID_NOT_CORRECT:             return "GF_ERROR_CHIP_ID_NOT_CORRECT";
	case GF_ERROR_DUPLICATE_AREA:                  return "GF_ERROR_DUPLICATE_AREA";
	case GF_ERROR_SPI_COMMUNICATION:               return "GF_ERROR_SPI_COMMUNICATION";
	case GF_ERROR_FINGER_NOT_EXIST:                return "GF_ERROR_FINGER_NOT_EXIST";
	case GF_ERROR_TA_DEAD:                         return "GF_ERROR_TA_DEAD";
	case GF_ERROR_INVALID_FINGER_PRESS:            return "GF_ERROR_INVALID_FINGER_PRESS";
	case GF_ERROR_INVALID_HAT_VERSION:             return "GF_ERROR_INVALID_HAT_VERSION";
	case GF_ERROR_INVALID_CHALLENGE:               return "GF_ERROR_INVALID_CHALLENGE";
	case GF_ERROR_UNTRUSTED_ENROLL:                return "GF_ERROR_UNTRUSTED_ENROLL";
	case GF_ERROR_INVALID_BASE:                    return "GF_ERROR_INVALID_BASE";
	case GF_ERROR_SENSOR_BROKEN_CHECK_ALGO_ERROR:  return "GF_ERROR_SENSOR_BROKEN_CHECK_ALGO_ERROR";
	case GF_ERROR_SENSOR_IS_BROKEN:                return "GF_ERROR_SENSOR_IS_BROKEN";
	case GF_ERROR_SENSOR_NOT_AVAILABLE:            return "GF_ERROR_SENSOR_NOT_AVAILABLE";
	case GF_ERROR_MATCH_FAIL_AND_RETRY:            return "GF_ERROR_MATCH_FAIL_AND_RETRY";
	case GF_ERROR_FINGER_NOT_LEAVE:                return "GF_ERROR_FINGER_NOT_LEAVE";
	case GF_ERROR_UNKNOWN_CMD:                     return "GF_ERROR_UNKNOWN_CMD";
	case GF_ERROR_NO_GROUP_ID:                     return "GF_ERROR_NO_GROUP_ID";
	case GF_ERROR_TOO_FAST:                        return "GF_ERROR_TOO_FAST";
	case GF_ERROR_ALGO_DIRTY_FINGER:               return "GF_ERROR_ALGO_DIRTY_FINGER";
	case GF_ERROR_PREPROCESS_FAIL_AND_RETRY:       return "GF_ERROR_PREPROCESS_FAIL_AND_RETRY";
	case GF_ERROR_CRC_CHECK_FAILED_AND_RETRY:      return "GF_ERROR_CRC_CHECK_FAILED_AND_RETRY";
	case GF_ERROR_ALGO_COVER_BROKEN:               return "GF_ERROR_ALGO_COVER_BROKEN";
	case GF_ERROR_NEED_RESET:                      return "GF_ERROR_NEED_RESET";
	case GF_ERROR_WRONG_REG_VALUE:                 return "GF_ERROR_WRONG_REG_VALUE";
	case GF_ERROR_TOO_SLOW:                        return "GF_ERROR_TOO_SLOW";
	case GF_ERROR_SWIPE_ENROLL_INCREASE_RATE_FAIL: return "GF_ERROR_SWIPE_ENROLL_INCREASE_RATE_FAIL";
	case GF_ERROR_WRAPPER_ERROR:                   return "GF_ERROR_WRAPPER_ERROR";
	case GF_ERROR_TEMPORARY_LOCKOUT:               return "GF_ERROR_TEMPORARY_LOCKOUT";
	case GF_ERROR_PERMANENT_LOCKOUT:               return "GF_ERROR_PERMANENT_LOCKOUT";
	case GF_ERROR_DO_NOT_NOTIFY:                   return "GF_ERROR_DO_NOT_NOTIFY";
	default:                                       return "GF_ERROR_UNKNOWN";
	}
}
