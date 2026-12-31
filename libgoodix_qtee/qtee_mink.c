/*
 * qtee_mink.c - Direct /dev/tee0 QTEE 5.2.0 MINK IPC transport for libgoodix_qtee
 *
 * Implements:
 *   - /dev/tee0 open, version check, TEE_IOC_SHM_ALLOC + mmap
 *   - Same-fd TEE_IOC_SUPPL_RECV / TEE_IOC_SUPPL_SEND multi-threaded worker pool
 *   - Inline RFC 8949 CBOR credentials IIO callback object ({1: uid, 6: epoch_ms})
 *   - IClientEnv::registerAsClient & IClientEnv::open
 *   - Split ELF64 (.b00..b08) TA reassembler + IAppLoader::loadFromRegion
 *   - IQSEEComCompat / IAppLegacy command invocation with IMemRegion patching
 *
 * SPDX-License-Identifier: LGPL-2.1-or-later
 */

#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include <elf.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <unistd.h>

#include "qtee_internal.h"

/* ============================================================================
 * Inline RFC 8949 CBOR Credentials Encoder + IIO Callback Object
 *
 * Encodes definite 2-entry map { 1: uint32(uid), 6: uint64(epoch_ms) }
 * matching qualcomm/quic-teec libqcomtee/src/objects/credentials_obj.c.
 * ========================================================================== */

typedef struct {
	uint8_t buf[64];
	size_t  len;
} creds_iio_t;

static size_t cbor_put_uint(uint8_t *p, uint64_t val)
{
	if (val <= 23) {
		p[0] = (uint8_t)val;
		return 1;
	} else if (val <= 0xff) {
		p[0] = 0x18;
		p[1] = (uint8_t)val;
		return 2;
	} else if (val <= 0xffff) {
		p[0] = 0x19;
		p[1] = (uint8_t)(val >> 8);
		p[2] = (uint8_t)val;
		return 3;
	} else if (val <= 0xffffffffULL) {
		p[0] = 0x1a;
		p[1] = (uint8_t)(val >> 24);
		p[2] = (uint8_t)(val >> 16);
		p[3] = (uint8_t)(val >> 8);
		p[4] = (uint8_t)val;
		return 5;
	} else {
		p[0] = 0x1b;
		for (int i = 0; i < 8; i++)
			p[1 + i] = (uint8_t)(val >> (56 - i * 8));
		return 9;
	}
}

static void creds_iio_init(creds_iio_t *c)
{
	struct timeval tv;
	gettimeofday(&tv, NULL);
	uint64_t epoch_ms = (uint64_t)tv.tv_sec * 1000ULL + (uint64_t)(tv.tv_usec / 1000ULL);
	uint32_t uid = (uint32_t)getuid();

	size_t pos = 0;
	c->buf[pos++] = 0xa2;                  /* CBOR definite map of 2 pairs */
	pos += cbor_put_uint(c->buf + pos, 1); /* attr_uid = 1 */
	pos += cbor_put_uint(c->buf + pos, uid);
	pos += cbor_put_uint(c->buf + pos, 6); /* attr_system_time = 6 */
	pos += cbor_put_uint(c->buf + pos, epoch_ms);
	c->len = pos;
}

static int32_t creds_iio_dispatch(qtee_ctx_t *q,
				  void *userdata,
				  uint32_t op,
				  struct tee_ioctl_param *params,
				  uint32_t num_params)
{
	(void)q;
	creds_iio_t *c = (creds_iio_t *)userdata;

	if (op == MINK_IIO_OP_GET_LENGTH) {
		if (num_params != 1 || params[0].attr != TEE_IOCTL_PARAM_ATTR_TYPE_UBUF_OUTPUT)
			return MINK_ERR_INVALID;
		/* Note: size_t == uint64_t on aarch64; pointer stays valid until SUPPL_SEND */
		params[0].a = (uintptr_t)&c->len;
		params[0].b = sizeof(uint64_t);
		return MINK_OK;
	}

	if (op == MINK_IIO_OP_READ_AT_OFFSET) {
		if (num_params != 2 ||
		    params[0].attr != TEE_IOCTL_PARAM_ATTR_TYPE_UBUF_INPUT ||
		    params[1].attr != TEE_IOCTL_PARAM_ATTR_TYPE_UBUF_OUTPUT ||
		    params[0].b < sizeof(uint64_t))
			return MINK_ERR_INVALID;

		uint64_t off = 0;
		memcpy(&off, (const void *)(uintptr_t)params[0].a, sizeof(off));
		if (off >= c->len)
			return MINK_ERR_INVALID;

		size_t avail = c->len - (size_t)off;
		if (avail > params[1].b)
			avail = (size_t)params[1].b;
		params[1].a = (uintptr_t)(c->buf + off);
		params[1].b = avail;
		return MINK_OK;
	}

	return MINK_ERR_INVALID;
}

static void creds_iio_release(void *userdata)
{
	free(userdata);
}

/* ============================================================================
 * Callback Object Table & Supplicant Worker Pool
 * ========================================================================== */

uint64_t qtee_cb_register(qtee_ctx_t *q,
			  qtee_cb_dispatch_fn dispatch,
			  qtee_cb_release_fn release,
			  void *userdata)
{
	pthread_mutex_lock(&q->cb_lock);
	for (size_t i = 0; i < QTEE_MAX_CB_OBJS; i++) {
		if (!q->cb_objs[i].in_use) {
			uint64_t id = ++q->next_cb_id;
			if (id == 0)
				id = ++q->next_cb_id;
			q->cb_objs[i].in_use   = true;
			q->cb_objs[i].id       = id;
			q->cb_objs[i].dispatch = dispatch;
			q->cb_objs[i].release  = release;
			q->cb_objs[i].userdata = userdata;
			q->cb_objs[i].refs     = 1;
			pthread_mutex_unlock(&q->cb_lock);
			return id;
		}
	}
	pthread_mutex_unlock(&q->cb_lock);
	return 0;
}

static qtee_cb_entry_t *cb_acquire(qtee_ctx_t *q, uint64_t id)
{
	pthread_mutex_lock(&q->cb_lock);
	for (size_t i = 0; i < QTEE_MAX_CB_OBJS; i++) {
		if (q->cb_objs[i].in_use && q->cb_objs[i].id == id && q->cb_objs[i].refs > 0) {
			q->cb_objs[i].refs++;
			pthread_mutex_unlock(&q->cb_lock);
			return &q->cb_objs[i];
		}
	}
	pthread_mutex_unlock(&q->cb_lock);
	return NULL;
}

static void cb_put(qtee_ctx_t *q, qtee_cb_entry_t *e)
{
	if (!e)
		return;
	qtee_cb_release_fn rel = NULL;
	void *ud = NULL;
	pthread_mutex_lock(&q->cb_lock);
	if (e->in_use && e->refs > 0 && --e->refs == 0) {
		rel = e->release;
		ud  = e->userdata;
		e->in_use   = false;
		e->id       = 0;
		e->dispatch = NULL;
		e->release  = NULL;
		e->userdata = NULL;
	}
	pthread_mutex_unlock(&q->cb_lock);
	if (rel)
		rel(ud);
}

void qtee_cb_unregister(qtee_ctx_t *q, uint64_t cb_id)
{
	if (!q || !cb_id)
		return;
	qtee_cb_release_fn rel = NULL;
	void *ud = NULL;
	pthread_mutex_lock(&q->cb_lock);
	for (size_t i = 0; i < QTEE_MAX_CB_OBJS; i++) {
		if (q->cb_objs[i].in_use && q->cb_objs[i].id == cb_id) {
			if (q->cb_objs[i].refs > 0 && --q->cb_objs[i].refs == 0) {
				rel = q->cb_objs[i].release;
				ud  = q->cb_objs[i].userdata;
				q->cb_objs[i].in_use   = false;
				q->cb_objs[i].id       = 0;
				q->cb_objs[i].dispatch = NULL;
				q->cb_objs[i].release  = NULL;
				q->cb_objs[i].userdata = NULL;
			}
			break;
		}
	}
	pthread_mutex_unlock(&q->cb_lock);
	if (rel)
		rel(ud);
}

static void *supplicant_thread_main(void *arg)
{
	qtee_ctx_t *q = (qtee_ctx_t *)arg;

	/*
	 * Disable cancellation everywhere except around TEE_IOC_SUPPL_RECV
	 * (which holds zero locks or heap allocations). Async cancellation is
	 * required because glibc sets SA_RESTART on SIGCANCEL and ioctl() is
	 * not a POSIX cancellation point, while qcomtee has no .flush handler
	 * to wake threads blocked in wait_for_completion_interruptible().
	 */
	pthread_setcancelstate(PTHREAD_CANCEL_DISABLE, NULL);
	pthread_setcanceltype(PTHREAD_CANCEL_ASYNCHRONOUS, NULL);

	union {
		struct tee_iocl_supp_recv_arg recv;
		struct tee_iocl_supp_send_arg send;
		uint8_t raw[sizeof(struct tee_iocl_supp_recv_arg) +
			    (QTEE_MAX_PARAMS + 1) * sizeof(struct tee_ioctl_param)];
	} io;
	uint64_t in_buf[QTEE_SUPPL_DISP_BUF / sizeof(uint64_t)];

	while (!atomic_load(&q->stopping)) {
		int tfd = atomic_load(&q->tee_fd);
		if (tfd < 0)
			break;

		memset(&io, 0, sizeof(io));
		io.recv.num_params = QTEE_MAX_PARAMS + 1;

		struct tee_ioctl_param *tp = (struct tee_ioctl_param *)(&io.recv + 1);
		tp[0].attr = TEE_IOCTL_PARAM_ATTR_TYPE_VALUE_INOUT | TEE_IOCTL_PARAM_ATTR_META;
		tp[0].a = (uintptr_t)in_buf;
		tp[0].b = sizeof(in_buf);
		tp[0].c = 0;

		struct tee_ioctl_buf_data bd = {
			.buf_ptr = (uintptr_t)&io,
			.buf_len = sizeof(io.recv) + (QTEE_MAX_PARAMS + 1) * sizeof(struct tee_ioctl_param),
		};

		if (atomic_load(&q->stopping))
			break;
		pthread_setcancelstate(PTHREAD_CANCEL_ENABLE, NULL);
		int irc = ioctl(tfd, TEE_IOC_SUPPL_RECV, &bd);
		int saved_errno = errno;
		pthread_setcancelstate(PTHREAD_CANCEL_DISABLE, NULL);

		if (irc < 0) {
			if (saved_errno == EINTR) {
				if (atomic_load(&q->stopping))
					break;
				continue;
			}
			if (!atomic_load(&q->stopping))
				QTEE_LOG_DBG(q, "SUPPL_RECV exited: %s", strerror(saved_errno));
			break;
		}

		uint32_t func = io.recv.func;
		uint32_t total_np = io.recv.num_params;
		if (total_np < 1 || total_np > QTEE_MAX_PARAMS + 1)
			continue;

		uint64_t cb_id  = tp[0].a;
		uint64_t req_id = tp[0].b;
		uint32_t np     = total_np - 1;

		qtee_cb_entry_t *entry = cb_acquire(q, cb_id);

		if (func == QTEE_OP_RELEASE) {
			/*
			 * Kernel already dequeued OP_RELEASE; do NOT call SUPPL_SEND.
			 * Drop the TEE's ref AND our temporary acquire ref.
			 */
			if (entry) {
				cb_put(q, entry); /* drop TEE ref */
				cb_put(q, entry); /* drop acquire ref */
			}
			continue;
		}

		/* qcomtee_msg.h maps negative Linux -errno (e.g. -ENODEV -> DEFUNCT -90) */
		int32_t res = -ENODEV;
		uint32_t out_np = 0;

		if (entry && entry->dispatch) {
			res = entry->dispatch(q, entry->userdata, func, tp + 1, np);
			out_np = (res == MINK_OK) ? np : 0;
		}

		/* Build TEE_IOC_SUPPL_SEND preserving original tp[1..np] attrs */
		struct tee_ioctl_param *stp = (struct tee_ioctl_param *)(&io.send + 1);
		if (stp != tp)
			memmove(stp + 1, tp + 1, out_np * sizeof(struct tee_ioctl_param));
		io.send.ret = (uint32_t)res;
		io.send.num_params = out_np + 1;

		stp[0].attr = TEE_IOCTL_PARAM_ATTR_TYPE_VALUE_OUTPUT | TEE_IOCTL_PARAM_ATTR_META;
		stp[0].a = req_id;
		stp[0].b = 0;
		stp[0].c = 0;

		bd.buf_ptr = (uintptr_t)&io;
		bd.buf_len = sizeof(io.send) + (out_np + 1) * sizeof(struct tee_ioctl_param);

		if (ioctl(tfd, TEE_IOC_SUPPL_SEND, &bd) < 0) {
			QTEE_LOG_DBG(q, "SUPPL_SEND failed: %s (cb=%llu op=%u)",
				     strerror(errno), (unsigned long long)cb_id, func);
		}

		if (entry)
			cb_put(q, entry);
	}

	return NULL;
}

/* ============================================================================
 * Core IOCTL Wrappers (SHM Alloc & Object Invoke)
 * ========================================================================== */

int qtee_shm_alloc(qtee_ctx_t *q, size_t size, qtee_shm_t *out)
{
	if (!q || !out || size == 0)
		return -EINVAL;

	memset(out, 0, sizeof(*out));
	out->fd = -1;

	struct tee_ioctl_shm_alloc_data data = {
		.size  = size,
		.flags = 0,
		.id    = 0,
	};

	int tfd = atomic_load(&q->tee_fd);
	if (tfd < 0)
		return -EBADF;

	int fd = ioctl(tfd, TEE_IOC_SHM_ALLOC, &data);
	if (fd < 0) {
		QTEE_LOG_ERR("TEE_IOC_SHM_ALLOC(%zu) failed: %s", size, strerror(errno));
		return -errno;
	}
	(void)fcntl(fd, F_SETFD, FD_CLOEXEC);

	void *addr = mmap(NULL, data.size, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
	if (addr == MAP_FAILED) {
		int err = errno;
		close(fd);
		QTEE_LOG_ERR("mmap(shm %lluB) failed: %s", (unsigned long long)data.size, strerror(err));
		return -err;
	}

	out->fd   = fd;
	out->id   = data.id;
	out->addr = addr;
	out->size = (size_t)data.size;
	return 0;
}

void qtee_shm_free(qtee_shm_t *shm)
{
	if (!shm)
		return;
	if (shm->addr && shm->addr != MAP_FAILED && shm->size > 0)
		munmap(shm->addr, shm->size);
	if (shm->fd >= 0)
		close(shm->fd);
	shm->addr = NULL;
	shm->size = 0;
	shm->fd   = -1;
	shm->id   = 0;
}

int qtee_invoke(qtee_ctx_t *q,
		uint64_t obj_id,
		uint32_t op,
		struct tee_ioctl_param *params,
		uint32_t num_params,
		int32_t *mink_ret)
{
	int tfd = q ? atomic_load(&q->tee_fd) : -1;
	if (!q || tfd < 0 || num_params > QTEE_MAX_PARAMS)
		return -EINVAL;

	uint8_t stack_buf[sizeof(struct qtee_ioctl_object_invoke_arg) +
			  QTEE_MAX_PARAMS * sizeof(struct tee_ioctl_param)];
	memset(stack_buf, 0, sizeof(stack_buf));

	struct qtee_ioctl_object_invoke_arg *arg = (struct qtee_ioctl_object_invoke_arg *)stack_buf;
	struct tee_ioctl_param *tp = (struct tee_ioctl_param *)(arg + 1);

	arg->id         = obj_id;
	arg->op         = op;
	arg->ret        = 0;
	arg->num_params = num_params;

	if (num_params > 0 && params)
		memcpy(tp, params, num_params * sizeof(*params));

	struct tee_ioctl_buf_data bd = {
		.buf_ptr = (uintptr_t)arg,
		.buf_len = sizeof(*arg) + num_params * sizeof(struct tee_ioctl_param),
	};

	/* Retry transient ioctl -EBUSY and MINK Object_ERROR_BUSY (-99) */
	int rc = -1;
	for (int attempt = 0; attempt < 25; attempt++) {
		arg->ret = 0;
		rc = ioctl(tfd, TEE_IOC_OBJECT_INVOKE, &bd);
		if (rc == 0) {
			if ((int32_t)arg->ret == MINK_ERR_BUSY) {
				usleep(5000);
				continue;
			}
			break;
		}
		if (errno != EBUSY && errno != EINTR)
			break;
		usleep(20000);
	}
	if (rc < 0)
		return -errno;

	if (mink_ret)
		*mink_ret = (int32_t)arg->ret;

	if (arg->ret == MINK_OK && num_params > 0 && params)
		memcpy(params, tp, num_params * sizeof(*params));

	return 0;
}

void qtee_release_obj(qtee_ctx_t *q, uint64_t *obj_id)
{
	if (!q || !obj_id || *obj_id == TEE_OBJREF_NULL)
		return;
	int32_t dummy = 0;
	(void)qtee_invoke(q, *obj_id, QTEE_OP_RELEASE, NULL, 0, &dummy);
	*obj_id = TEE_OBJREF_NULL;
}

/* ============================================================================
 * Context Lifecycle (/dev/tee0 + Supplicant + IClientEnv)
 * ========================================================================== */

int qtee_open(const char *tee_dev, const char *storage_dir, bool debug, qtee_ctx_t **out)
{
	if (!tee_dev || !storage_dir || !out)
		return -EINVAL;
	*out = NULL;

	qtee_ctx_t *q = calloc(1, sizeof(*q));
	if (!q)
		return -ENOMEM;

	atomic_init(&q->tee_fd, -1);
	q->debug        = debug;
	q->client_env   = TEE_OBJREF_NULL;
	q->app_loader   = TEE_OBJREF_NULL;
	q->reg_listener = TEE_OBJREF_NULL;
	q->app_ctrl     = TEE_OBJREF_NULL;
	q->app_obj      = TEE_OBJREF_NULL;
	snprintf(q->storage_dir, sizeof(q->storage_dir), "%s", storage_dir);
	pthread_mutex_init(&q->cb_lock, NULL);
	atomic_init(&q->stopping, false);
	atomic_init(&q->fs_calls, 0);
	atomic_init(&q->gpfs_calls, 0);
	atomic_init(&q->time_calls, 0);
	atomic_init(&q->rpmb_calls, 0);

	int fd = open(tee_dev, O_RDWR | O_CLOEXEC);
	if (fd < 0) {
		QTEE_LOG_ERR("open('%s') failed: %s", tee_dev, strerror(errno));
		qtee_close(q);
		return -errno;
	}
	atomic_store(&q->tee_fd, fd);

	struct tee_ioctl_version_data ver;
	memset(&ver, 0, sizeof(ver));
	if (ioctl(fd, TEE_IOC_VERSION, &ver) < 0) {
		QTEE_LOG_ERR("TEE_IOC_VERSION failed: %s", strerror(errno));
		qtee_close(q);
		return -errno;
	}
	QTEE_LOG_DBG(q, "%s: impl_id=%u impl_caps=0x%x gen_caps=0x%x",
		     tee_dev, ver.impl_id, ver.impl_caps, ver.gen_caps);

	if (ver.impl_id != TEE_IMPL_ID_QTEE || !(ver.gen_caps & TEE_GEN_CAP_OBJREF)) {
		QTEE_LOG_ERR("unexpected TEE driver (impl_id=%u gen_caps=0x%x)",
			     ver.impl_id, ver.gen_caps);
		qtee_close(q);
		return -ENOTSUP;
	}

	/* Start supplicant worker threads BEFORE passing any USER CBO to QTEE! */
	for (int i = 0; i < QTEE_SUPPL_THREADS; i++) {
		if (pthread_create(&q->suppl_threads[i], NULL, supplicant_thread_main, q) != 0) {
			QTEE_LOG_ERR("failed to create supplicant thread %d", i);
			qtee_close(q);
			return -EAGAIN;
		}
		q->suppl_thread_count++;
	}

	/* Register credentials IIO CBO and call root op=2 (IClientEnv_OP_registerAsClient) */
	creds_iio_t *creds = calloc(1, sizeof(*creds));
	if (!creds) {
		qtee_close(q);
		return -ENOMEM;
	}
	creds_iio_init(creds);

	uint64_t creds_cb = qtee_cb_register(q, creds_iio_dispatch, creds_iio_release, creds);
	if (!creds_cb) {
		free(creds);
		qtee_close(q);
		return -ENOMEM;
	}

	struct tee_ioctl_param params[2];
	memset(params, 0, sizeof(params));
	params[0].attr = TEE_IOCTL_PARAM_ATTR_TYPE_OBJREF_INPUT;
	params[0].a = creds_cb;
	params[0].b = QCOMTEE_OBJREF_FLAG_USER;
	params[1].attr = TEE_IOCTL_PARAM_ATTR_TYPE_OBJREF_OUTPUT;

	int32_t mink_ret = 0;
	int rc = qtee_invoke(q, TEE_OBJREF_NULL, MINK_CLIENTENV_OP_REGISTER_AS_CLIENT,
			     params, 2, &mink_ret);
	if (rc < 0 || mink_ret != MINK_OK) {
		QTEE_LOG_ERR("IClientEnv::registerAsClient failed: ioctl=%d mink_ret=%d", rc, mink_ret);
		qtee_cb_unregister(q, creds_cb);
		qtee_close(q);
		return -EIO;
	}
	q->client_env = params[1].a;
	QTEE_LOG_DBG(q, "IClientEnv acquired (obj_id=%llu)", (unsigned long long)q->client_env);

	*out = q;
	return 0;
}

void qtee_close(qtee_ctx_t *q)
{
	if (!q)
		return;

	/*
	 * Strict teardown order (prevents deadlock on TEE_IOC_SUPPL_RECV,
	 * UAF in supplicant callbacks, and fd-reuse races in multi-threaded callers):
	 *   1. While supplicant threads + tee_fd are alive: unload TA and release
	 *      QTEE objects (reg_listener, app_loader, client_env).
	 *   2. Set stopping, cancel & join ALL supplicant threads (which wakes any
	 *      thread blocked inside qcomtee's wait_for_completion_interruptible).
	 *   3. Only AFTER all threads have exited: close tee_fd (now deterministically
	 *      runs tee_release/qcomtee_close_context), tear down listeners (unmapping
	 *      SHMs, closing tracked FDs/DIRs, destroying mutexes), and free cb_objs.
	 */
	qtee_unload_ta(q);
	qtee_release_obj(q, &q->reg_listener);
	qtee_release_obj(q, &q->app_loader);
	qtee_release_obj(q, &q->client_env);

	atomic_store(&q->stopping, true);
	for (int i = 0; i < q->suppl_thread_count; i++)
		(void)pthread_cancel(q->suppl_threads[i]);
	for (int i = 0; i < q->suppl_thread_count; i++)
		pthread_join(q->suppl_threads[i], NULL);
	q->suppl_thread_count = 0;

	int fd = atomic_exchange(&q->tee_fd, -1);
	if (fd >= 0)
		close(fd);

	qtee_listeners_stop(q);

	/* Free any remaining callback entries */
	for (size_t i = 0; i < QTEE_MAX_CB_OBJS; i++) {
		if (q->cb_objs[i].in_use) {
			qtee_cb_release_fn rel = q->cb_objs[i].release;
			void *ud = q->cb_objs[i].userdata;
			q->cb_objs[i].in_use = false;
			if (rel)
				rel(ud);
		}
	}

	pthread_mutex_destroy(&q->cb_lock);
	free(q);
}

/* ============================================================================
 * Split ELF64 (.b00..b08) Reassembly & TA Loading via IAppLoader
 * ========================================================================== */

static int read_file_all(const char *path, uint8_t **buf_out, size_t *size_out)
{
	int fd = open(path, O_RDONLY | O_CLOEXEC);
	if (fd < 0)
		return -errno;

	struct stat st;
	if (fstat(fd, &st) < 0 || st.st_size <= 0) {
		int err = errno ? errno : EINVAL;
		close(fd);
		return -err;
	}

	uint8_t *buf = malloc((size_t)st.st_size);
	if (!buf) {
		close(fd);
		return -ENOMEM;
	}

	size_t off = 0;
	while (off < (size_t)st.st_size) {
		ssize_t r = read(fd, buf + off, (size_t)st.st_size - off);
		if (r <= 0) {
			if (r < 0 && errno == EINTR)
				continue;
			free(buf);
			close(fd);
			return -EIO;
		}
		off += (size_t)r;
	}
	close(fd);
	*buf_out = buf;
	*size_out = off;
	return 0;
}

static int reassemble_split_ta_to_shm(qtee_ctx_t *q,
				      const char *ta_dir,
				      const char *ta_name,
				      qtee_shm_t *shm_out)
{
	char path[PATH_MAX];
	uint8_t *b00 = NULL;
	size_t b00_len = 0;

	snprintf(path, sizeof(path), "%s/%s.b00", ta_dir, ta_name);
	int rc = read_file_all(path, &b00, &b00_len);
	if (rc < 0) {
		QTEE_LOG_DBG(q, "cannot open %s: %s", path, strerror(-rc));
		return rc;
	}

	if (b00_len < sizeof(Elf64_Ehdr) ||
	    memcmp(b00, ELFMAG, SELFMAG) != 0 ||
	    b00[EI_CLASS] != ELFCLASS64) {
		QTEE_LOG_ERR("invalid ELF64 header in %s", path);
		free(b00);
		return -EINVAL;
	}

	Elf64_Ehdr ehdr;
	memcpy(&ehdr, b00, sizeof(ehdr));
	if (ehdr.e_phnum == 0 || ehdr.e_phnum > 64 ||
	    ehdr.e_phoff > b00_len ||
	    (size_t)ehdr.e_phnum * sizeof(Elf64_Phdr) > b00_len - ehdr.e_phoff) {
		QTEE_LOG_ERR("invalid PHDR table in %s", path);
		free(b00);
		return -EINVAL;
	}

	/* Compute total reassembled size from segment offsets + .bNN file sizes */
	size_t total_size = b00_len;
	size_t seg_offs[64] = {0};
	size_t seg_sizes[64] = {0};

	for (uint16_t i = 1; i < ehdr.e_phnum; i++) {
		Elf64_Phdr ph;
		memcpy(&ph, b00 + ehdr.e_phoff + i * sizeof(Elf64_Phdr), sizeof(ph));
		seg_offs[i] = (size_t)ph.p_offset;

		snprintf(path, sizeof(path), "%s/%s.b%02u", ta_dir, ta_name, i);
		struct stat st;
		if (stat(path, &st) < 0) {
			/* Some ELF segments have filesz=0 with no .bNN file */
			if (ph.p_filesz == 0) {
				seg_sizes[i] = 0;
				continue;
			}
			QTEE_LOG_ERR("missing split segment %s", path);
			free(b00);
			return -errno;
		}
		if (st.st_size < 0 || (uint64_t)st.st_size > 64ULL * 1024 * 1024) {
			free(b00);
			return -EFBIG;
		}
		seg_sizes[i] = (size_t)st.st_size;
		if (seg_offs[i] > (64ULL * 1024 * 1024) - seg_sizes[i]) {
			free(b00);
			return -EFBIG;
		}
		if (seg_offs[i] + seg_sizes[i] > total_size)
			total_size = seg_offs[i] + seg_sizes[i];
	}

	if (qtee_shm_alloc(q, total_size, shm_out) < 0) {
		free(b00);
		return -ENOMEM;
	}

	memset(shm_out->addr, 0, shm_out->size);
	memcpy(shm_out->addr, b00, b00_len);
	free(b00);

	for (uint16_t i = 1; i < ehdr.e_phnum; i++) {
		if (seg_sizes[i] == 0)
			continue;
		snprintf(path, sizeof(path), "%s/%s.b%02u", ta_dir, ta_name, i);
		int fd = open(path, O_RDONLY | O_CLOEXEC);
		if (fd < 0) {
			qtee_shm_free(shm_out);
			return -errno;
		}
		uint8_t *dst = (uint8_t *)shm_out->addr + seg_offs[i];
		size_t done = 0;
		while (done < seg_sizes[i]) {
			ssize_t r = read(fd, dst + done, seg_sizes[i] - done);
			if (r <= 0) {
				if (r < 0 && errno == EINTR)
					continue;
				close(fd);
				qtee_shm_free(shm_out);
				return -EIO;
			}
			done += (size_t)r;
		}
		close(fd);
	}

	QTEE_LOG_DBG(q, "reassembled %s/%s (%u segments, %zu bytes, shm=%zu bytes)",
		     ta_dir, ta_name, ehdr.e_phnum, total_size, shm_out->size);
	return 0;
}

int qtee_load_split_ta(qtee_ctx_t *q,
		       const char *ta_dir,
		       const char *ta_name,
		       const char *dist_name)
{
	(void)dist_name;
	if (!q || !ta_dir || !ta_name)
		return -EINVAL;

	/* Open CQSEEComCompatAppLoader (UID = 122 / 0x7a) */
	if (q->app_loader == TEE_OBJREF_NULL) {
		uint32_t uid = MINK_UID_QSEECOM_COMPAT_APP_LOADER;
		struct tee_ioctl_param params[2];
		memset(params, 0, sizeof(params));
		params[0].attr = TEE_IOCTL_PARAM_ATTR_TYPE_UBUF_INPUT;
		params[0].a = (uintptr_t)&uid;
		params[0].b = sizeof(uid);
		params[1].attr = TEE_IOCTL_PARAM_ATTR_TYPE_OBJREF_OUTPUT;

		int32_t mink_ret = 0;
		int rc = qtee_invoke(q, q->client_env, MINK_CLIENTENV_OP_OPEN,
				     params, 2, &mink_ret);
		if (rc < 0 || mink_ret != MINK_OK) {
			QTEE_LOG_ERR("IClientEnv::open(CQSEEComCompatAppLoader=122) failed: ioctl=%d mink_ret=%d",
				     rc, mink_ret);
			return -EIO;
		}
		q->app_loader = params[1].a;
		QTEE_LOG_DBG(q, "CQSEEComCompatAppLoader opened (obj=%llu)",
			     (unsigned long long)q->app_loader);
	}

	/* First check if TA is already loaded via lookupTA (op 2): (1, 1, 0, 1) */
	{
		uint32_t arch_type = 0;
		struct tee_ioctl_param lp[3];
		memset(lp, 0, sizeof(lp));
		lp[0].attr = TEE_IOCTL_PARAM_ATTR_TYPE_UBUF_INPUT;
		lp[0].a = (uintptr_t)ta_name;
		lp[0].b = strlen(ta_name);
		lp[1].attr = TEE_IOCTL_PARAM_ATTR_TYPE_UBUF_OUTPUT;
		lp[1].a = (uintptr_t)&arch_type;
		lp[1].b = sizeof(arch_type);
		lp[2].attr = TEE_IOCTL_PARAM_ATTR_TYPE_OBJREF_OUTPUT;

		int32_t mink_ret = 0;
		if (qtee_invoke(q, q->app_loader, MINK_COMPAT_LOADER_OP_LOOKUP_TA,
				lp, 3, &mink_ret) == 0 && mink_ret == MINK_OK) {
			q->app_obj = lp[2].a;
			q->app_loaded_by_us = false;
			QTEE_LOG_DBG(q, "attached to already-loaded TA '%s' (arch=%u, obj=%llu)",
				     ta_name, arch_type, (unsigned long long)q->app_obj);
			return 0;
		}
	}

	qtee_shm_t ta_shm = { .fd = -1 };
	int rc = reassemble_split_ta_to_shm(q, ta_dir, ta_name, &ta_shm);
	if (rc < 0)
		return rc;

	/* IQSEEComCompatAppLoader::loadFromRegion (op 0): (1, 0, 1, 1) */
	struct tee_ioctl_param params[3];
	memset(params, 0, sizeof(params));
	params[0].attr = TEE_IOCTL_PARAM_ATTR_TYPE_UBUF_INPUT;
	params[0].a = (uintptr_t)ta_name;
	params[0].b = strlen(ta_name);
	params[1].attr = TEE_IOCTL_PARAM_ATTR_TYPE_OBJREF_INPUT;
	params[1].a = (uint64_t)(uint32_t)ta_shm.id;
	params[1].b = QCOMTEE_OBJREF_FLAG_MEM;
	params[2].attr = TEE_IOCTL_PARAM_ATTR_TYPE_OBJREF_OUTPUT;

	int32_t mink_ret = 0;
	rc = qtee_invoke(q, q->app_loader, MINK_COMPAT_LOADER_OP_LOAD_REGION,
			 params, 3, &mink_ret);

	/* Donate/unmap TA image SHM immediately so 9.1 MiB CMA is freed once QTEE drops it */
	qtee_shm_free(&ta_shm);

	if (rc == 0 && mink_ret == MINK_OK) {
		q->app_obj = params[2].a;
		q->app_loaded_by_us = true;
		QTEE_LOG_DBG(q, "TA '%s' loaded via CQSEEComCompatAppLoader::loadFromRegion (obj=%llu)",
			     ta_name, (unsigned long long)q->app_obj);
		return 0;
	}

	if (rc == 0 && mink_ret == MINK_COMPAT_LOADER_ERR_ALREADY_LOADED) {
		uint32_t arch_type = 0;
		struct tee_ioctl_param lp[3];
		memset(lp, 0, sizeof(lp));
		lp[0].attr = TEE_IOCTL_PARAM_ATTR_TYPE_UBUF_INPUT;
		lp[0].a = (uintptr_t)ta_name;
		lp[0].b = strlen(ta_name);
		lp[1].attr = TEE_IOCTL_PARAM_ATTR_TYPE_UBUF_OUTPUT;
		lp[1].a = (uintptr_t)&arch_type;
		lp[1].b = sizeof(arch_type);
		lp[2].attr = TEE_IOCTL_PARAM_ATTR_TYPE_OBJREF_OUTPUT;

		int32_t lret = 0;
		if (qtee_invoke(q, q->app_loader, MINK_COMPAT_LOADER_OP_LOOKUP_TA,
				lp, 3, &lret) == 0 && lret == MINK_OK) {
			q->app_obj = lp[2].a;
			q->app_loaded_by_us = false;
			QTEE_LOG_DBG(q, "attached to concurrently-loaded TA '%s' (arch=%u, obj=%llu)",
				     ta_name, arch_type, (unsigned long long)q->app_obj);
			return 0;
		}
	}

	QTEE_LOG_ERR("IQSEEComCompatAppLoader::loadFromRegion('%s') failed: ioctl=%d mink_ret=%d",
		     ta_name, rc, mink_ret);
	return -EIO;
}

void qtee_unload_ta(qtee_ctx_t *q)
{
	if (!q)
		return;
	if (q->app_obj != TEE_OBJREF_NULL) {
		/*
		 * Always unload goodixfp64 on close (OP_UNLOAD, falling back to
		 * OP_DISCONNECT only if unload is rejected). Because /dev/goodix_fp
		 * power-cycles the sensor on close, each open() must re-run
		 * GF_CMD_INIT + GF_CMD_INIT_FINISHED, which allocates TrustZone
		 * heap that GF_CMD_EXIT does not free. Leaving goodixfp64 resident
		 * leaks TZ heap until GF_ERROR_OUT_OF_MEMORY (1001) after ~5-6
		 * cycles; OP_UNLOAD cleanly reclaims 100% of TA heap on blanc's
		 * QTEE 5.2.0 and also self-heals stale/OOM resident TAs.
		 */
		int32_t mink_ret = 0;
		int rc = qtee_invoke(q, q->app_obj, MINK_COMPAT_OP_UNLOAD, NULL, 0, &mink_ret);
		if (rc < 0 || mink_ret != MINK_OK) {
			QTEE_LOG_DBG(q, "OP_UNLOAD returned ioctl=%d ret=%d; falling back to OP_DISCONNECT",
				     rc, mink_ret);
			int32_t dret = 0;
			(void)qtee_invoke(q, q->app_obj, MINK_COMPAT_OP_DISCONNECT, NULL, 0, &dret);
		} else {
			QTEE_LOG_DBG(q, "unloaded TA cleanly (obj=%llu, loaded_by_us=%d)",
				     (unsigned long long)q->app_obj, q->app_loaded_by_us ? 1 : 0);
		}
		qtee_release_obj(q, &q->app_obj);
		q->app_loaded_by_us = false;
	}
	qtee_release_obj(q, &q->app_ctrl);
}

/* ============================================================================
 * IQSEEComCompat::sendRequest (op 0, counts = (4, 2, 4, 0))
 *
 * Patches shm physical/DMA address into req at embeddedBufOffsets[0].
 * ========================================================================== */

int qtee_send_modified_cmd(qtee_ctx_t *q,
			   gf_qsee_req_t *req,
			   gf_qsee_rsp_t *rsp,
			   const qtee_shm_t *shm,
			   uint32_t shm_offset_in_req)
{
	if (!q || !req || !rsp || !shm || q->app_obj == TEE_OBJREF_NULL)
		return -EINVAL;

	/*
	 * IQSEEComCompat::sendRequest (op = 0), ObjectCounts_pack(4, 2, 4, 0):
	 *   BI[0]: reqIn (gf_qsee_req_t, 40B)
	 *   BI[1]: rspIn (gf_qsee_rsp_t, 8B)
	 *   BI[2]: embeddedBufOffsets (1-element uint32_t[1], 4B)
	 *   BI[3]: is64 (uint32_t: 0=32-bit PA patch; fallback 1 if QTEE demands 64-bit for ELF64)
	 *   BO[4]: reqOut (40B)
	 *   BO[5]: rspOut (8B)
	 *   OI[6]: smo1 (MEM objref)
	 *   OI[7..9]: smo2..4 (TEE_OBJREF_NULL)
	 */
	static _Atomic int s_use_is64 = 0;
	uint32_t offset = shm_offset_in_req;
	uint32_t is64 = (uint32_t)atomic_load(&s_use_is64);
	gf_qsee_req_t req_out;
	gf_qsee_rsp_t rsp_in;

	for (int mode_try = 0; mode_try < 2; mode_try++) {
		memset(&req_out, 0, sizeof(req_out));
		memset(&rsp_in, 0, sizeof(rsp_in));
		memset(rsp, 0, sizeof(*rsp));

		struct tee_ioctl_param params[10];
		memset(params, 0, sizeof(params));

		params[0].attr = TEE_IOCTL_PARAM_ATTR_TYPE_UBUF_INPUT;
		params[0].a = (uintptr_t)req;
		params[0].b = sizeof(*req);

		params[1].attr = TEE_IOCTL_PARAM_ATTR_TYPE_UBUF_INPUT;
		params[1].a = (uintptr_t)&rsp_in;
		params[1].b = sizeof(rsp_in);

		params[2].attr = TEE_IOCTL_PARAM_ATTR_TYPE_UBUF_INPUT;
		params[2].a = (uintptr_t)&offset;
		params[2].b = sizeof(offset);

		params[3].attr = TEE_IOCTL_PARAM_ATTR_TYPE_UBUF_INPUT;
		params[3].a = (uintptr_t)&is64;
		params[3].b = sizeof(is64);

		params[4].attr = TEE_IOCTL_PARAM_ATTR_TYPE_UBUF_OUTPUT;
		params[4].a = (uintptr_t)&req_out;
		params[4].b = sizeof(req_out);

		params[5].attr = TEE_IOCTL_PARAM_ATTR_TYPE_UBUF_OUTPUT;
		params[5].a = (uintptr_t)rsp;
		params[5].b = sizeof(*rsp);

		params[6].attr = TEE_IOCTL_PARAM_ATTR_TYPE_OBJREF_INPUT;
		params[6].a = (uint64_t)(uint32_t)shm->id;
		params[6].b = QCOMTEE_OBJREF_FLAG_MEM;

		for (int i = 7; i < 10; i++) {
			params[i].attr = TEE_IOCTL_PARAM_ATTR_TYPE_OBJREF_INPUT;
			params[i].a = TEE_OBJREF_NULL;
			params[i].b = 0;
		}

		int32_t mink_ret = 0;
		int rc = qtee_invoke(q, q->app_obj, MINK_COMPAT_OP_SEND_REQUEST,
				     params, 10, &mink_ret);
		if (rc == 0 && mink_ret == MINK_OK) {
			if (mode_try > 0)
				atomic_store(&s_use_is64, (int)is64);
			return 0;
		}

		if (rc == 0 && mink_ret == MINK_ERR_INVALID && is64 == 0 && mode_try == 0) {
			QTEE_LOG_DBG(q, "IQSEEComCompat::sendRequest(is64=0) returned INVALID; retrying is64=1");
			is64 = 1;
			continue;
		}
		QTEE_LOG_ERR("IQSEEComCompat::sendRequest(is64=%u) failed: ioctl=%d mink_ret=%d",
			     is64, rc, mink_ret);
		return rc < 0 ? rc : -EIO;
	}
	return -EIO;
}
