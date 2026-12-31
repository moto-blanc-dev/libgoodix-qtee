/*
 * Goodix QTEE (Milan-F / goodixfp64) driver for libfprint
 *
 * Copyright (C) 2026 Motorola Razr Fold (blanc) Mainline Port
 *
 * This library is free software; you can redistribute it and/or
 * modify it under the terms of the GNU Lesser General Public
 * License as published by the Free Software Foundation; either
 * version 2.1 of the License, or (at your option) any later version.
 *
 * This library is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the GNU
 * Lesser General Public License for more details.
 *
 * You should have received a copy of the GNU Lesser General Public
 * License along with this library; if not, write to the Free Software
 * Foundation, Inc., 51 Franklin Street, Fifth Floor, Boston, MA 02110-1301 USA
 */

#define FP_COMPONENT "goodixqtee"

#include <errno.h>
#include <unistd.h>

#include "drivers_api.h"
#include "goodix_qtee.h"

#define GOODIXQTEE_DEVICE_ID             "goodix-qtee-blanc"
#define GOODIXQTEE_DEVICE_NAME           "Goodix QTEE Fingerprint (GF_CHIP_3656ZS1)"
#define GOODIXQTEE_DEFAULT_ENROLL_STAGES 20
#define GOODIXQTEE_GROUP_ID              0

#define FPI_TYPE_DEVICE_GOODIXQTEE (fpi_device_goodixqtee_get_type ())
G_DECLARE_FINAL_TYPE (FpiDeviceGoodixQtee,
                      fpi_device_goodixqtee,
                      FPI,
                      DEVICE_GOODIXQTEE,
                      FpDevice)

struct _FpiDeviceGoodixQtee
{
  FpDevice           parent;
  GMutex             lock;
  GCond              qtee_cond;
  goodix_qtee_t     *qtee;
  goodix_qtee_info_t info;
  gboolean           info_valid;
  gboolean           needs_reopen;
  GSource           *prewarm_idle_source;
  gboolean           prewarm_in_progress;
  gboolean           prewarm_done;
  gboolean           open_in_progress;
  gchar             *fp_dev_path;
  gint               nr_enroll_stages;
};

G_DEFINE_TYPE (FpiDeviceGoodixQtee, fpi_device_goodixqtee, FP_TYPE_DEVICE)

static FpPrint *
goodixqtee_make_print (FpiDeviceGoodixQtee *self,
                       uint32_t             group_id,
                       uint32_t             finger_id)
{
  FpPrint *print;
  GVariant *data;
  g_autofree gchar *desc = NULL;

  print = fp_print_new (FP_DEVICE (self));
  fpi_print_set_type (print, FPI_PRINT_RAW);
  fpi_print_set_device_stored (print, TRUE);

  data = g_variant_new ("(uu)", group_id, finger_id);
  desc = g_strdup_printf ("goodixqtee:%u:%u", group_id, finger_id);
  g_object_set (print,
                "fpi-data", data,
                "description", desc,
                NULL);

  return print;
}

static gboolean
goodixqtee_parse_print (FpPrint  *print,
                        uint32_t *out_group_id,
                        uint32_t *out_finger_id)
{
  g_autoptr(GVariant) data = NULL;

  if (!print || !out_group_id || !out_finger_id)
    return FALSE;

  g_object_get (print, "fpi-data", &data, NULL);
  if (!data || !g_variant_is_of_type (data, G_VARIANT_TYPE ("(uu)")))
    return FALSE;

  g_variant_get (data, "(uu)", out_group_id, out_finger_id);
  return TRUE;
}

static GError *
goodixqtee_retry_to_gerror (goodix_qtee_retry_t retry)
{
  switch (retry)
    {
    case GOODIX_QTEE_RETRY_NONE:
      return NULL;

    case GOODIX_QTEE_RETRY_TOO_SHORT:
      return fpi_device_retry_new (FP_DEVICE_RETRY_TOO_SHORT);

    case GOODIX_QTEE_RETRY_CENTER_FINGER:
      return fpi_device_retry_new (FP_DEVICE_RETRY_CENTER_FINGER);

    case GOODIX_QTEE_RETRY_REMOVE_FINGER:
      return fpi_device_retry_new (FP_DEVICE_RETRY_REMOVE_FINGER);

    case GOODIX_QTEE_RETRY_GENERAL:
    default:
      return fpi_device_retry_new (FP_DEVICE_RETRY_GENERAL);
    }
}

static GError *
goodixqtee_status_to_gerror (int status, int32_t ta_errno, const char *op)
{
  const char *st_msg = goodix_qtee_strerror (status);
  const char *ta_msg = ta_errno ? goodix_qtee_ta_strerror (ta_errno) : "none";

  switch ((goodix_qtee_status_t) status)
    {
    case GOODIX_QTEE_OK:
      return NULL;

    case GOODIX_QTEE_ERR_CANCELLED:
      return g_error_new_literal (G_IO_ERROR, G_IO_ERROR_CANCELLED,
                                  "Operation was cancelled");

    case GOODIX_QTEE_ERR_NO_SPACE:
      return fpi_device_error_new_msg (FP_DEVICE_ERROR_DATA_FULL,
                                       "%s: %s (ta=%d %s)",
                                       op, st_msg, ta_errno, ta_msg);

    case GOODIX_QTEE_ERR_NOT_FOUND:
      return fpi_device_error_new_msg (FP_DEVICE_ERROR_DATA_NOT_FOUND,
                                       "%s: %s (ta=%d %s)",
                                       op, st_msg, ta_errno, ta_msg);

    case GOODIX_QTEE_ERR_BUSY:
      return fpi_device_error_new_msg (FP_DEVICE_ERROR_BUSY,
                                       "%s: %s", op, st_msg);

    case GOODIX_QTEE_ERR_INVAL:
      return fpi_device_error_new_msg (FP_DEVICE_ERROR_DATA_INVALID,
                                       "%s: %s", op, st_msg);

    case GOODIX_QTEE_ERR_TA:
    case GOODIX_QTEE_ERR_TEE:
      return fpi_device_error_new_msg (FP_DEVICE_ERROR_PROTO,
                                       "%s: %s (ta=%d %s)",
                                       op, st_msg, ta_errno, ta_msg);

    case GOODIX_QTEE_ERR_IO:
    case GOODIX_QTEE_ERR_NOMEM:
    case GOODIX_QTEE_ERR_TIMEOUT:
    case GOODIX_QTEE_ERR_HW_BROKEN:
    case GOODIX_QTEE_ERR_LOCKOUT:
    default:
      return fpi_device_error_new_msg (FP_DEVICE_ERROR_GENERAL,
                                       "%s: %s (ta=%d %s)",
                                       op, st_msg, ta_errno, ta_msg);
    }
}

static gboolean
goodixqtee_is_fatal_error (int status, int32_t ta_errno)
{
  return status == GOODIX_QTEE_ERR_TEE ||
         status == GOODIX_QTEE_ERR_IO ||
         status == GOODIX_QTEE_ERR_HW_BROKEN ||
         status == GOODIX_QTEE_ERR_NOMEM ||
         (status == GOODIX_QTEE_ERR_TA && ta_errno == 1001);
}

static void
goodixqtee_maybe_mark_reopen (FpiDeviceGoodixQtee *self,
                              int                  status,
                              int32_t              ta_errno)
{
  if (goodixqtee_is_fatal_error (status, ta_errno))
    {
      fp_warn ("Marking Goodix QTEE session for reopen after fatal error rc=%d ta=%d",
               status, ta_errno);
      g_mutex_lock (&self->lock);
      self->needs_reopen = TRUE;
      g_mutex_unlock (&self->lock);
    }
}

static void
goodixqtee_init_config (FpiDeviceGoodixQtee  *self,
                        goodix_qtee_config_t *cfg)
{
  goodix_qtee_config_default (cfg);
  if (self->fp_dev_path && self->fp_dev_path[0] != '\0')
    cfg->fp_dev = self->fp_dev_path;
  cfg->group_id = GOODIXQTEE_GROUP_ID;
}

static gint
goodixqtee_clamp_enroll_stages (uint32_t max_enroll_stages)
{
  if (max_enroll_stages >= 3 && max_enroll_stages <= 32)
    return (gint) max_enroll_stages;
  return GOODIXQTEE_DEFAULT_ENROLL_STAGES;
}

/* =========================================================================
 * Background Boot Pre-Warm (opens & parks TA in GF_MODE_SLEEP after probe)
 * ========================================================================= */
typedef struct
{
  goodix_qtee_config_t cfg;
  gchar               *fp_dev_copy;
  goodix_qtee_info_t   info;
  int                  rc;
} PrewarmTaskData;

static void
prewarm_task_data_free (gpointer p)
{
  PrewarmTaskData *td = p;

  g_free (td->fp_dev_copy);
  g_free (td);
}

static void
goodixqtee_cancel_prewarm_idle (FpiDeviceGoodixQtee *self)
{
  GSource *src;

  g_mutex_lock (&self->lock);
  src = g_steal_pointer (&self->prewarm_idle_source);
  g_mutex_unlock (&self->lock);

  if (src)
    {
      g_source_destroy (src);
      g_source_unref (src);
    }
}

static void
prewarm_thread_func (GTask        *task,
                     gpointer      source_object,
                     gpointer      task_data,
                     GCancellable *cancellable G_GNUC_UNUSED)
{
  FpiDeviceGoodixQtee *self = FPI_DEVICE_GOODIXQTEE (source_object);
  PrewarmTaskData *td = task_data;
  goodix_qtee_t *qtee = NULL;
  goodix_qtee_info_t info;
  int rc;

  memset (&info, 0, sizeof (info));

  rc = goodix_qtee_open (&td->cfg, &qtee);
  if (rc == GOODIX_QTEE_OK && qtee != NULL)
    {
      int suspend_rc;

      (void) goodix_qtee_get_info (qtee, &info);
      suspend_rc = goodix_qtee_suspend_idle (qtee);
      if (suspend_rc != GOODIX_QTEE_OK)
        {
          goodix_qtee_close (qtee);
          qtee = NULL;
          rc = suspend_rc;
        }
    }

  g_mutex_lock (&self->lock);
  if (rc == GOODIX_QTEE_OK && qtee != NULL && self->qtee == NULL)
    {
      self->qtee = qtee;
      self->info = info;
      self->info_valid = TRUE;
      self->needs_reopen = FALSE;
      qtee = NULL;
    }
  self->prewarm_in_progress = FALSE;
  g_cond_broadcast (&self->qtee_cond);
  g_mutex_unlock (&self->lock);

  if (qtee != NULL)
    goodix_qtee_close (qtee);

  td->rc = rc;
  td->info = info;
  g_task_return_boolean (task, rc == GOODIX_QTEE_OK);
}

static void
prewarm_task_done (GObject      *source_object G_GNUC_UNUSED,
                   GAsyncResult *res,
                   gpointer      user_data G_GNUC_UNUSED)
{
  PrewarmTaskData *td = g_task_get_task_data (G_TASK (res));

  if (td->rc == GOODIX_QTEE_OK)
    {
      g_message ("goodixqtee: boot pre-warm complete (%s, chip_type=0x%x, ta=%s); parked in GF_MODE_SLEEP",
                 td->info.chip_name[0] ? td->info.chip_name : "goodixfp64",
                 td->info.chip_type,
                 td->info.ta_version);
    }
  else
    {
      fp_warn ("goodixqtee: boot pre-warm failed: rc=%d (%s); will cold-open on first claim",
               td->rc, goodix_qtee_strerror (td->rc));
    }
}

static gboolean
prewarm_idle_cb (gpointer user_data)
{
  FpiDeviceGoodixQtee *self = FPI_DEVICE_GOODIXQTEE (user_data);
  GSource *src = NULL;
  PrewarmTaskData *td;
  g_autoptr(GTask) task = NULL;

  g_mutex_lock (&self->lock);
  src = g_steal_pointer (&self->prewarm_idle_source);
  if (self->qtee != NULL || self->open_in_progress ||
      self->prewarm_in_progress || self->prewarm_done)
    {
      g_mutex_unlock (&self->lock);
      if (src)
        g_source_unref (src);
      return G_SOURCE_REMOVE;
    }
  self->prewarm_in_progress = TRUE;
  self->prewarm_done = TRUE;
  g_mutex_unlock (&self->lock);

  if (src)
    g_source_unref (src);

  td = g_new0 (PrewarmTaskData, 1);
  td->fp_dev_copy = g_strdup (self->fp_dev_path ? self->fp_dev_path : GOODIX_QTEE_DEFAULT_FP_DEV);
  goodixqtee_init_config (self, &td->cfg);
  td->cfg.fp_dev = td->fp_dev_copy;

  task = g_task_new (self, NULL, prewarm_task_done, NULL);
  g_task_set_task_data (task, td, prewarm_task_data_free);
  g_task_run_in_thread (task, prewarm_thread_func);

  return G_SOURCE_REMOVE;
}

/* =========================================================================
 * Probe (lightweight — does NOT power up sensor or invoke QTEE TA)
 * ========================================================================= */
static void
dev_probe (FpDevice *dev)
{
  FpiDeviceGoodixQtee *self = FPI_DEVICE_GOODIXQTEE (dev);
  const gchar *misc_path;
  const gchar *no_prewarm;

  misc_path = (const gchar *) fpi_device_get_udev_data (dev, FPI_DEVICE_UDEV_SUBTYPE_MISC);
  g_free (self->fp_dev_path);
  self->fp_dev_path = g_strdup (misc_path ? misc_path : GOODIX_QTEE_DEFAULT_FP_DEV);

  /*
   * Verify device nodes are accessible without powering up /dev/goodix_fp or
   * loading/recalibrating the QTEE TA during fprintd startup or fprintd-list
   * (matches xiaomi-piano's non-intrusive probe; avoids double open/close
   * thrashing and accidental FDT calibration while a finger rests on the
   * power button).
   */
  if (access (self->fp_dev_path, R_OK | W_OK) != 0)
    {
      int saved_errno = errno;
      fpi_device_probe_complete (dev, NULL, NULL,
                                 fpi_device_error_new_msg (FP_DEVICE_ERROR_GENERAL,
                                                           "Cannot access %s: %s",
                                                           self->fp_dev_path,
                                                           g_strerror (saved_errno)));
      return;
    }

  if (access (GOODIX_QTEE_DEFAULT_TEE_DEV, R_OK | W_OK) != 0)
    {
      int saved_errno = errno;
      fpi_device_probe_complete (dev, NULL, NULL,
                                 fpi_device_error_new_msg (FP_DEVICE_ERROR_GENERAL,
                                                           "Cannot access %s: %s",
                                                           GOODIX_QTEE_DEFAULT_TEE_DEV,
                                                           g_strerror (saved_errno)));
      return;
    }

  self->nr_enroll_stages = GOODIXQTEE_DEFAULT_ENROLL_STAGES;
  fpi_device_set_nr_enroll_stages (dev, self->nr_enroll_stages);

  fp_info ("Probed %s (fp=%s, tee=%s, stages=%d)",
           GOODIXQTEE_DEVICE_NAME,
           self->fp_dev_path,
           GOODIX_QTEE_DEFAULT_TEE_DEV,
           self->nr_enroll_stages);

  /*
   * Schedule a background pre-warm after probe completes so cold TA load and
   * unobstructed FDT/image calibration happen immediately at boot (when no
   * finger is pressing the power button) and park cleanly in GF_MODE_SLEEP.
   */
  no_prewarm = g_getenv ("GOODIXQTEE_NO_PREWARM");
  if (!no_prewarm || no_prewarm[0] == '\0' || g_strcmp0 (no_prewarm, "0") == 0)
    {
      GSource *src = g_idle_source_new ();

      g_source_set_callback (src, prewarm_idle_cb, self, NULL);
      g_mutex_lock (&self->lock);
      if (!self->prewarm_done && !self->prewarm_in_progress && !self->prewarm_idle_source)
        {
          self->prewarm_idle_source = g_source_ref (src);
          g_source_attach (src, g_main_context_get_thread_default ());
        }
      g_mutex_unlock (&self->lock);
      g_source_unref (src);
    }

  fpi_device_probe_complete (dev, GOODIXQTEE_DEVICE_ID, GOODIXQTEE_DEVICE_NAME, NULL);
}

/* =========================================================================
 * Open / Close (persistent warm TA lifecycle across Claim/Release)
 * ========================================================================= */
typedef struct
{
  goodix_qtee_config_t cfg;
  gchar               *fp_dev_copy;
  goodix_qtee_t       *qtee;
  goodix_qtee_info_t   info;
  gboolean             needs_reopen;
  gboolean             warm_resumed;
  int                  rc;
  int32_t              ta_errno;
} OpenTaskData;

static void
open_task_data_free (gpointer p)
{
  OpenTaskData *td = p;

  if (td->qtee)
    goodix_qtee_close (td->qtee);
  g_free (td->fp_dev_copy);
  g_free (td);
}

static void
open_thread_func (GTask        *task,
                  gpointer      source_object,
                  gpointer      task_data,
                  GCancellable *cancellable G_GNUC_UNUSED)
{
  FpiDeviceGoodixQtee *self = FPI_DEVICE_GOODIXQTEE (source_object);
  OpenTaskData *td = task_data;

  /* Wait for any in-flight boot pre-warm off the main thread and adopt its handle. */
  g_mutex_lock (&self->lock);
  while (self->prewarm_in_progress)
    g_cond_wait (&self->qtee_cond, &self->lock);
  if (td->qtee == NULL && self->qtee != NULL)
    {
      td->qtee = g_steal_pointer (&self->qtee);
      td->needs_reopen = td->needs_reopen || self->needs_reopen;
      self->needs_reopen = FALSE;
    }
  g_mutex_unlock (&self->lock);

  if (td->qtee != NULL)
    {
      if (!td->needs_reopen)
        {
          td->rc = goodix_qtee_resume_active (td->qtee);
          if (td->rc == GOODIX_QTEE_OK)
            {
              (void) goodix_qtee_get_info (td->qtee, &td->info);
              td->warm_resumed = TRUE;
              g_task_return_boolean (task, TRUE);
              return;
            }

          td->ta_errno = goodix_qtee_get_last_ta_errno (td->qtee);
          fp_warn ("goodix_qtee_resume_active failed: rc=%d (%s) ta=%d (%s); reopening TA",
                   td->rc, goodix_qtee_strerror (td->rc),
                   td->ta_errno, goodix_qtee_ta_strerror (td->ta_errno));
          g_clear_pointer (&td->qtee, goodix_qtee_close);
          td->ta_errno = 0;
        }
      else
        {
          fp_info ("Recycling persistent Goodix QTEE session (needs_reopen)");
          g_clear_pointer (&td->qtee, goodix_qtee_close);
        }
    }

  for (int attempt = 0; attempt < 2; attempt++)
    {
      g_clear_pointer (&td->qtee, goodix_qtee_close);
      td->rc = goodix_qtee_open (&td->cfg, &td->qtee);
      if (td->rc == GOODIX_QTEE_OK && td->qtee != NULL)
        {
          (void) goodix_qtee_get_info (td->qtee, &td->info);
          break;
        }
      if (attempt == 0 &&
          (td->rc == GOODIX_QTEE_ERR_TEE ||
           td->rc == GOODIX_QTEE_ERR_IO))
        {
          fp_warn ("goodix_qtee_open attempt 1 failed (rc=%d %s); retrying in 100ms",
                   td->rc, goodix_qtee_strerror (td->rc));
          g_usleep (100 * 1000);
          continue;
        }
      break;
    }

  g_task_return_boolean (task, td->rc == GOODIX_QTEE_OK && td->qtee != NULL);
}

static void
open_task_done (GObject      *source_object,
                GAsyncResult *res,
                gpointer      user_data G_GNUC_UNUSED)
{
  FpDevice *dev = FP_DEVICE (source_object);
  FpiDeviceGoodixQtee *self = FPI_DEVICE_GOODIXQTEE (dev);
  OpenTaskData *td = g_task_get_task_data (G_TASK (res));

  if (td->rc != GOODIX_QTEE_OK || td->qtee == NULL)
    {
      g_mutex_lock (&self->lock);
      self->open_in_progress = FALSE;
      g_mutex_unlock (&self->lock);

      fp_warn ("goodix_qtee_open failed: rc=%d (%s)",
               td->rc, goodix_qtee_strerror (td->rc));
      GError *err = goodixqtee_status_to_gerror (td->rc, td->ta_errno, "open");
      fpi_device_open_complete (dev, err);
      return;
    }

  g_mutex_lock (&self->lock);
  g_clear_pointer (&self->qtee, goodix_qtee_close);
  self->qtee = g_steal_pointer (&td->qtee);
  self->info = td->info;
  self->info_valid = TRUE;
  self->needs_reopen = FALSE;
  self->open_in_progress = FALSE;
  g_mutex_unlock (&self->lock);

  self->nr_enroll_stages = goodixqtee_clamp_enroll_stages (td->info.max_enroll_stages);
  fpi_device_set_nr_enroll_stages (dev, self->nr_enroll_stages);

  if (td->warm_resumed)
    {
      fp_dbg ("Resumed warm Goodix QTEE session (chip_type=0x%x)", td->info.chip_type);
    }
  else
    {
      fp_info ("Opened %s (chip_type=0x%x, ta=%s, stages=%d, max_fingers=%u)",
               td->info.chip_name[0] ? td->info.chip_name : "goodixfp64",
               td->info.chip_type,
               td->info.ta_version,
               self->nr_enroll_stages,
               td->info.max_fingers);
    }

  fpi_device_open_complete (dev, NULL);
}

static void
dev_open (FpDevice *dev)
{
  FpiDeviceGoodixQtee *self = FPI_DEVICE_GOODIXQTEE (dev);
  OpenTaskData *td;
  g_autoptr(GTask) task = NULL;

  goodixqtee_cancel_prewarm_idle (self);

  td = g_new0 (OpenTaskData, 1);
  g_mutex_lock (&self->lock);
  self->open_in_progress = TRUE;
  self->prewarm_done = TRUE;
  if (!self->prewarm_in_progress)
    {
      td->qtee = g_steal_pointer (&self->qtee);
      td->needs_reopen = self->needs_reopen;
      self->needs_reopen = FALSE;
    }
  g_mutex_unlock (&self->lock);

  td->fp_dev_copy = g_strdup (self->fp_dev_path ? self->fp_dev_path : GOODIX_QTEE_DEFAULT_FP_DEV);
  goodixqtee_init_config (self, &td->cfg);
  td->cfg.fp_dev = td->fp_dev_copy;

  task = g_task_new (dev, NULL, open_task_done, NULL);
  g_task_set_task_data (task, td, open_task_data_free);
  g_task_run_in_thread (task, open_thread_func);
}

typedef struct
{
  goodix_qtee_t *qtee;
  gboolean       force_close;
} CloseTaskData;

static void
close_task_data_free (gpointer p)
{
  CloseTaskData *td = p;

  if (td->qtee)
    goodix_qtee_close (td->qtee);
  g_free (td);
}

static void
close_thread_func (GTask        *task,
                   gpointer      source_object G_GNUC_UNUSED,
                   gpointer      task_data,
                   GCancellable *cancellable G_GNUC_UNUSED)
{
  CloseTaskData *td = task_data;

  if (td->qtee)
    {
      if (td->force_close)
        {
          fp_info ("Closing Goodix QTEE session cleanly (needs_reopen)");
          g_clear_pointer (&td->qtee, goodix_qtee_close);
        }
      else
        {
          int rc = goodix_qtee_suspend_idle (td->qtee);
          if (rc != GOODIX_QTEE_OK)
            {
              fp_warn ("goodix_qtee_suspend_idle failed: rc=%d (%s); closing TA session",
                       rc, goodix_qtee_strerror (rc));
              g_clear_pointer (&td->qtee, goodix_qtee_close);
            }
        }
    }
  g_task_return_boolean (task, TRUE);
}

static void
close_task_done (GObject      *source_object,
                 GAsyncResult *res,
                 gpointer      user_data G_GNUC_UNUSED)
{
  FpDevice *dev = FP_DEVICE (source_object);
  FpiDeviceGoodixQtee *self = FPI_DEVICE_GOODIXQTEE (dev);
  CloseTaskData *td = g_task_get_task_data (G_TASK (res));

  if (td->qtee)
    {
      g_mutex_lock (&self->lock);
      g_clear_pointer (&self->qtee, goodix_qtee_close);
      self->qtee = g_steal_pointer (&td->qtee);
      g_mutex_unlock (&self->lock);
    }

  fpi_device_close_complete (dev, NULL);
}

static void
dev_close (FpDevice *dev)
{
  FpiDeviceGoodixQtee *self = FPI_DEVICE_GOODIXQTEE (dev);
  CloseTaskData *td;
  g_autoptr(GTask) task = NULL;

  td = g_new0 (CloseTaskData, 1);
  g_mutex_lock (&self->lock);
  td->qtee = g_steal_pointer (&self->qtee);
  td->force_close = self->needs_reopen;
  self->needs_reopen = FALSE;
  g_mutex_unlock (&self->lock);

  task = g_task_new (dev, NULL, close_task_done, NULL);
  g_task_set_task_data (task, td, close_task_data_free);
  g_task_run_in_thread (task, close_thread_func);
}

/* =========================================================================
 * Storage: List / Delete / Clear Storage
 * ========================================================================= */
typedef struct
{
  goodix_qtee_t         *qtee;
  goodix_qtee_template_t templates[GOODIX_QTEE_MAX_TEMPLATES];
  size_t                 count;
  int                    rc;
  int32_t                ta_errno;
} ListTaskData;

static void
list_thread_func (GTask        *task,
                  gpointer      source_object G_GNUC_UNUSED,
                  gpointer      task_data,
                  GCancellable *cancellable G_GNUC_UNUSED)
{
  ListTaskData *td = task_data;

  td->rc = goodix_qtee_enumerate (td->qtee,
                                  td->templates,
                                  GOODIX_QTEE_MAX_TEMPLATES,
                                  &td->count);
  if (td->rc != GOODIX_QTEE_OK)
    td->ta_errno = goodix_qtee_get_last_ta_errno (td->qtee);

  g_task_return_boolean (task, td->rc == GOODIX_QTEE_OK);
}

static void
list_task_done (GObject      *source_object,
                GAsyncResult *res,
                gpointer      user_data G_GNUC_UNUSED)
{
  FpDevice *dev = FP_DEVICE (source_object);
  FpiDeviceGoodixQtee *self = FPI_DEVICE_GOODIXQTEE (dev);
  ListTaskData *td = g_task_get_task_data (G_TASK (res));
  g_autoptr(GPtrArray) prints = NULL;

  if (td->rc != GOODIX_QTEE_OK)
    {
      goodixqtee_maybe_mark_reopen (self, td->rc, td->ta_errno);
      GError *err = goodixqtee_status_to_gerror (td->rc, td->ta_errno, "list");
      fpi_device_list_complete (dev, NULL, err);
      return;
    }

  prints = g_ptr_array_new_full ((guint) td->count, g_object_unref);
  for (size_t i = 0; i < td->count; i++)
    {
      FpPrint *p = goodixqtee_make_print (self,
                                          td->templates[i].group_id,
                                          td->templates[i].finger_id);
      g_object_ref_sink (p);
      g_ptr_array_add (prints, p);
    }

  fpi_device_list_complete (dev, g_steal_pointer (&prints), NULL);
}

static void
dev_list (FpDevice *dev)
{
  FpiDeviceGoodixQtee *self = FPI_DEVICE_GOODIXQTEE (dev);
  ListTaskData *td;
  g_autoptr(GTask) task = NULL;

  if (!self->qtee)
    {
      fpi_device_list_complete (dev, NULL, fpi_device_error_new (FP_DEVICE_ERROR_NOT_OPEN));
      return;
    }

  td = g_new0 (ListTaskData, 1);
  td->qtee = self->qtee;

  task = g_task_new (dev, NULL, list_task_done, NULL);
  g_task_set_task_data (task, td, g_free);
  g_task_run_in_thread (task, list_thread_func);
}

typedef struct
{
  goodix_qtee_t *qtee;
  uint32_t       group_id;
  uint32_t       finger_id;
  gboolean       clear_all;
  int            rc;
  int32_t        ta_errno;
} DeleteTaskData;

static void
delete_thread_func (GTask        *task,
                    gpointer      source_object G_GNUC_UNUSED,
                    gpointer      task_data,
                    GCancellable *cancellable G_GNUC_UNUSED)
{
  DeleteTaskData *td = task_data;

  if (td->clear_all)
    td->rc = goodix_qtee_remove_all (td->qtee, td->group_id);
  else
    td->rc = goodix_qtee_remove (td->qtee, td->group_id, td->finger_id);

  if (td->rc != GOODIX_QTEE_OK)
    td->ta_errno = goodix_qtee_get_last_ta_errno (td->qtee);

  g_task_return_boolean (task, td->rc == GOODIX_QTEE_OK);
}

static void
delete_task_done (GObject      *source_object,
                  GAsyncResult *res,
                  gpointer      user_data G_GNUC_UNUSED)
{
  FpDevice *dev = FP_DEVICE (source_object);
  FpiDeviceGoodixQtee *self = FPI_DEVICE_GOODIXQTEE (dev);
  DeleteTaskData *td = g_task_get_task_data (G_TASK (res));
  GError *err = NULL;

  if (td->rc != GOODIX_QTEE_OK)
    {
      goodixqtee_maybe_mark_reopen (self, td->rc, td->ta_errno);
      err = goodixqtee_status_to_gerror (td->rc, td->ta_errno,
                                         td->clear_all ? "clear_storage" : "delete");
    }

  if (td->clear_all)
    fpi_device_clear_storage_complete (dev, err);
  else
    fpi_device_delete_complete (dev, err);
}

static void
dev_delete (FpDevice *dev)
{
  FpiDeviceGoodixQtee *self = FPI_DEVICE_GOODIXQTEE (dev);
  FpPrint *print = NULL;
  uint32_t group_id = 0;
  uint32_t finger_id = 0;
  DeleteTaskData *td;
  g_autoptr(GTask) task = NULL;

  if (!self->qtee)
    {
      fpi_device_delete_complete (dev, fpi_device_error_new (FP_DEVICE_ERROR_NOT_OPEN));
      return;
    }

  fpi_device_get_delete_data (dev, &print);
  if (!goodixqtee_parse_print (print, &group_id, &finger_id))
    {
      fpi_device_delete_complete (dev, fpi_device_error_new (FP_DEVICE_ERROR_DATA_INVALID));
      return;
    }

  td = g_new0 (DeleteTaskData, 1);
  td->qtee = self->qtee;
  td->group_id = group_id;
  td->finger_id = finger_id;
  td->clear_all = FALSE;

  task = g_task_new (dev, NULL, delete_task_done, NULL);
  g_task_set_task_data (task, td, g_free);
  g_task_run_in_thread (task, delete_thread_func);
}

static void
dev_clear_storage (FpDevice *dev)
{
  FpiDeviceGoodixQtee *self = FPI_DEVICE_GOODIXQTEE (dev);
  DeleteTaskData *td;
  g_autoptr(GTask) task = NULL;

  if (!self->qtee)
    {
      fpi_device_clear_storage_complete (dev, fpi_device_error_new (FP_DEVICE_ERROR_NOT_OPEN));
      return;
    }

  td = g_new0 (DeleteTaskData, 1);
  td->qtee = self->qtee;
  td->group_id = GOODIXQTEE_GROUP_ID;
  td->clear_all = TRUE;

  task = g_task_new (dev, NULL, delete_task_done, NULL);
  g_task_set_task_data (task, td, g_free);
  g_task_run_in_thread (task, delete_thread_func);
}

/* =========================================================================
 * Identify (also backs Verify via libfprint's automatic 1-element gallery)
 * ========================================================================= */
typedef struct
{
  goodix_qtee_t            *qtee;
  gboolean                  gallery_empty;
  goodix_qtee_auth_result_t result;
  int                       rc;
  int32_t                   ta_errno;
  int                       cancel_rc;
  int32_t                   cancel_ta_errno;
} IdentifyTaskData;

static void
identify_thread_func (GTask        *task,
                      gpointer      source_object G_GNUC_UNUSED,
                      gpointer      task_data,
                      GCancellable *cancellable)
{
  IdentifyTaskData *td = task_data;
  int cancel_fd = -1;

  if (cancellable && g_cancellable_is_cancelled (cancellable))
    {
      td->rc = GOODIX_QTEE_ERR_CANCELLED;
      g_task_return_boolean (task, FALSE);
      return;
    }

  /*
   * Pre-enroll duplicate-check shortcut for fprintd:
   * When fprintd invokes identify with an empty gallery before the first
   * enrollment, check TA storage first. If TA also has 0 templates, return
   * GOODIX_QTEE_ERR_NOT_FOUND (FP_DEVICE_ERROR_DATA_NOT_FOUND) immediately
   * so fprintd proceeds straight to enrollment without wasting an extra touch.
   * If orphaned TA templates exist, continue to real auth so fprintd can GC them.
   */
  if (td->gallery_empty)
    {
      goodix_qtee_template_t templates[GOODIX_QTEE_MAX_TEMPLATES];
      size_t count = 0;

      if (goodix_qtee_enumerate (td->qtee,
                                 templates,
                                 GOODIX_QTEE_MAX_TEMPLATES,
                                 &count) == GOODIX_QTEE_OK &&
          count == 0)
        {
          td->rc = GOODIX_QTEE_ERR_NOT_FOUND;
          g_task_return_boolean (task, FALSE);
          return;
        }
    }

  td->rc = goodix_qtee_auth_start (td->qtee, GOODIXQTEE_GROUP_ID, 0);
  if (td->rc != GOODIX_QTEE_OK)
    {
      td->ta_errno = goodix_qtee_get_last_ta_errno (td->qtee);
      fp_warn ("goodix_qtee_auth_start failed: rc=%d (%s) ta=%d (%s)",
               td->rc, goodix_qtee_strerror (td->rc),
               td->ta_errno, goodix_qtee_ta_strerror (td->ta_errno));
      g_task_return_boolean (task, FALSE);
      return;
    }

  /*
   * Re-check cancellation immediately after auth_start(): auth_start() clears
   * internal ctx->cancelled before arming the sensor, so if dev_cancel() fired
   * while enumerate/auth_start was running, cancel the newly armed session now.
   */
  if (cancellable && g_cancellable_is_cancelled (cancellable))
    {
      td->cancel_rc = goodix_qtee_auth_cancel (td->qtee);
      if (td->cancel_rc != GOODIX_QTEE_OK)
        td->cancel_ta_errno = goodix_qtee_get_last_ta_errno (td->qtee);
      td->rc = GOODIX_QTEE_ERR_CANCELLED;
      g_task_return_boolean (task, FALSE);
      return;
    }

  if (cancellable)
    cancel_fd = g_cancellable_get_fd (cancellable);

  td->rc = goodix_qtee_auth_wait (td->qtee, cancel_fd, -1, &td->result);

  if (cancel_fd >= 0)
    g_cancellable_release_fd (cancellable);

  if (td->rc == GOODIX_QTEE_ERR_CANCELLED ||
      (cancellable && g_cancellable_is_cancelled (cancellable)))
    {
      td->cancel_rc = goodix_qtee_auth_cancel (td->qtee);
      if (td->cancel_rc != GOODIX_QTEE_OK)
        td->cancel_ta_errno = goodix_qtee_get_last_ta_errno (td->qtee);
      td->rc = GOODIX_QTEE_ERR_CANCELLED;
      g_task_return_boolean (task, FALSE);
      return;
    }

  if (td->rc != GOODIX_QTEE_OK)
    {
      td->ta_errno = goodix_qtee_get_last_ta_errno (td->qtee);
      fp_warn ("goodix_qtee_auth_wait failed: rc=%d (%s) ta=%d (%s)",
               td->rc, goodix_qtee_strerror (td->rc),
               td->ta_errno, goodix_qtee_ta_strerror (td->ta_errno));
      td->cancel_rc = goodix_qtee_auth_cancel (td->qtee);
      if (td->cancel_rc != GOODIX_QTEE_OK)
        td->cancel_ta_errno = goodix_qtee_get_last_ta_errno (td->qtee);
      g_task_return_boolean (task, FALSE);
      return;
    }

  /*
   * goodix_qtee_auth_wait() auto-finalizes on match; on retry or clean no-match
   * ensure TA leaves AUTHENTICATE mode before libfprint completes this action.
   */
  if (!td->result.matched)
    {
      td->cancel_rc = goodix_qtee_auth_cancel (td->qtee);
      if (td->cancel_rc != GOODIX_QTEE_OK)
        td->cancel_ta_errno = goodix_qtee_get_last_ta_errno (td->qtee);
    }

  g_task_return_boolean (task, TRUE);
}

static void
identify_task_done (GObject      *source_object,
                    GAsyncResult *res,
                    gpointer      user_data G_GNUC_UNUSED)
{
  FpDevice *dev = FP_DEVICE (source_object);
  FpiDeviceGoodixQtee *self = FPI_DEVICE_GOODIXQTEE (dev);
  IdentifyTaskData *td = g_task_get_task_data (G_TASK (res));

  fpi_device_report_finger_status_changes (dev,
                                           FP_FINGER_STATUS_NONE,
                                           FP_FINGER_STATUS_NEEDED | FP_FINGER_STATUS_PRESENT);

  if (td->cancel_rc != GOODIX_QTEE_OK)
    goodixqtee_maybe_mark_reopen (self, td->cancel_rc, td->cancel_ta_errno);

  if (td->rc != GOODIX_QTEE_OK)
    {
      goodixqtee_maybe_mark_reopen (self, td->rc, td->ta_errno);
      GError *err = goodixqtee_status_to_gerror (td->rc, td->ta_errno, "identify");
      fpi_device_identify_complete (dev, err);
      return;
    }

  if (td->result.retry != GOODIX_QTEE_RETRY_NONE)
    {
      GError *retry_err = goodixqtee_retry_to_gerror (td->result.retry);
      fpi_device_identify_report (dev, NULL, NULL, retry_err);
      fpi_device_identify_complete (dev, NULL);
      return;
    }

  if (td->result.matched)
    {
      GPtrArray *gallery = NULL;
      FpPrint *found;
      FpPrint *match = NULL;
      guint match_idx = 0;

      fpi_device_get_identify_data (dev, &gallery);
      found = goodixqtee_make_print (self, td->result.group_id, td->result.finger_id);

      if (gallery &&
          g_ptr_array_find_with_equal_func (gallery,
                                            found,
                                            (GEqualFunc) fp_print_equal,
                                            &match_idx))
        {
          match = g_ptr_array_index (gallery, match_idx);
          fp_print_set_finger (found, fp_print_get_finger (match));
        }

      /* Takes floating ref on @found; if match==NULL, fprintd may GC orphan @found. */
      fpi_device_identify_report (dev, match, found, NULL);
      fpi_device_identify_complete (dev, NULL);
      return;
    }

  /* Clean non-match */
  fpi_device_identify_report (dev, NULL, NULL, NULL);
  fpi_device_identify_complete (dev, NULL);
}

static void
dev_identify (FpDevice *dev)
{
  FpiDeviceGoodixQtee *self = FPI_DEVICE_GOODIXQTEE (dev);
  GPtrArray *gallery = NULL;
  IdentifyTaskData *td;
  g_autoptr(GTask) task = NULL;

  if (!self->qtee)
    {
      fpi_device_identify_complete (dev, fpi_device_error_new (FP_DEVICE_ERROR_NOT_OPEN));
      return;
    }

  fpi_device_get_identify_data (dev, &gallery);

  td = g_new0 (IdentifyTaskData, 1);
  td->qtee = self->qtee;
  td->gallery_empty = (gallery == NULL || gallery->len == 0);

  fpi_device_report_finger_status_changes (dev,
                                           FP_FINGER_STATUS_NEEDED,
                                           FP_FINGER_STATUS_NONE);

  task = g_task_new (dev, fpi_device_get_cancellable (dev), identify_task_done, NULL);
  g_task_set_task_data (task, td, g_free);
  g_task_run_in_thread (task, identify_thread_func);
}

/* =========================================================================
 * Enroll (marshals progress safely onto the GLib main loop)
 * ========================================================================= */
typedef struct
{
  FpDevice           *dev;
  GMainContext       *main_ctx;
  goodix_qtee_t      *qtee;
  gint                total_stages;
  gint                completed_stages;
  uint32_t            group_id;
  uint32_t            finger_id;
  gboolean            duplicate;
  int                 rc;
  int32_t             ta_errno;
  int                 cancel_rc;
  int32_t             cancel_ta_errno;

  /* Synchronization for ordered main-thread progress dispatch */
  GMutex              prog_mu;
  GCond               prog_cv;
  gboolean            prog_done;
  gint                prog_new_total;
  gint                prog_completed;
  goodix_qtee_retry_t prog_retry;
} EnrollTaskData;

static void
enroll_task_data_free (gpointer p)
{
  EnrollTaskData *td = p;

  g_clear_pointer (&td->main_ctx, g_main_context_unref);
  g_cond_clear (&td->prog_cv);
  g_mutex_clear (&td->prog_mu);
  g_free (td);
}

static gboolean
enroll_progress_on_main (gpointer user_data)
{
  EnrollTaskData *td = user_data;
  FpiDeviceGoodixQtee *self = FPI_DEVICE_GOODIXQTEE (td->dev);

  if (fpi_device_get_current_action (td->dev) == FPI_DEVICE_ACTION_ENROLL &&
      !fpi_device_action_is_cancelled (td->dev))
    {
      if (td->prog_new_total > 0 && td->prog_new_total != self->nr_enroll_stages)
        {
          self->nr_enroll_stages = td->prog_new_total;
          fpi_device_set_nr_enroll_stages (td->dev, self->nr_enroll_stages);
        }

      GError *retry_err = goodixqtee_retry_to_gerror (td->prog_retry);
      fpi_device_enroll_progress (td->dev, td->prog_completed, NULL, retry_err);
    }

  g_mutex_lock (&td->prog_mu);
  td->prog_done = TRUE;
  g_cond_signal (&td->prog_cv);
  g_mutex_unlock (&td->prog_mu);

  return G_SOURCE_REMOVE;
}

static void
enroll_dispatch_progress_sync (EnrollTaskData     *td,
                               gint                new_total,
                               gint                completed,
                               goodix_qtee_retry_t retry)
{
  g_mutex_lock (&td->prog_mu);
  td->prog_done = FALSE;
  td->prog_new_total = new_total;
  td->prog_completed = completed;
  td->prog_retry = retry;
  g_mutex_unlock (&td->prog_mu);

  g_main_context_invoke (td->main_ctx, enroll_progress_on_main, td);

  g_mutex_lock (&td->prog_mu);
  while (!td->prog_done)
    g_cond_wait (&td->prog_cv, &td->prog_mu);
  g_mutex_unlock (&td->prog_mu);
}

static void
enroll_thread_func (GTask        *task,
                    gpointer      source_object G_GNUC_UNUSED,
                    gpointer      task_data,
                    GCancellable *cancellable)
{
  EnrollTaskData *td = task_data;
  int cancel_fd = -1;
  gboolean started = FALSE;
  gboolean seen_stage = FALSE;

  if (cancellable && g_cancellable_is_cancelled (cancellable))
    {
      td->rc = GOODIX_QTEE_ERR_CANCELLED;
      g_task_return_boolean (task, FALSE);
      return;
    }

  td->rc = goodix_qtee_enroll_start (td->qtee, GOODIXQTEE_GROUP_ID);
  if (td->rc != GOODIX_QTEE_OK)
    {
      td->ta_errno = goodix_qtee_get_last_ta_errno (td->qtee);
      fp_warn ("goodix_qtee_enroll_start failed: rc=%d (%s) ta=%d (%s)",
               td->rc, goodix_qtee_strerror (td->rc),
               td->ta_errno, goodix_qtee_ta_strerror (td->ta_errno));
      g_task_return_boolean (task, FALSE);
      return;
    }
  started = TRUE;

  if (cancellable && g_cancellable_is_cancelled (cancellable))
    {
      td->rc = GOODIX_QTEE_ERR_CANCELLED;
      td->cancel_rc = goodix_qtee_enroll_cancel (td->qtee);
      if (td->cancel_rc != GOODIX_QTEE_OK)
        td->cancel_ta_errno = goodix_qtee_get_last_ta_errno (td->qtee);
      g_task_return_boolean (task, FALSE);
      return;
    }

  if (cancellable)
    cancel_fd = g_cancellable_get_fd (cancellable);

  for (;;)
    {
      goodix_qtee_enroll_event_t ev;
      memset (&ev, 0, sizeof (ev));

      td->rc = goodix_qtee_enroll_step (td->qtee, cancel_fd, -1, &ev);
      if (td->rc == GOODIX_QTEE_ERR_CANCELLED ||
          (cancellable && g_cancellable_is_cancelled (cancellable)))
        {
          td->rc = GOODIX_QTEE_ERR_CANCELLED;
          break;
        }
      if (td->rc != GOODIX_QTEE_OK)
        {
          td->ta_errno = goodix_qtee_get_last_ta_errno (td->qtee);
          break;
        }

      if (ev.duplicate)
        {
          td->duplicate = TRUE;
          td->ta_errno = ev.ta_errno;
          td->rc = GOODIX_QTEE_ERR_TA;
          break;
        }

      if (ev.retry != GOODIX_QTEE_RETRY_NONE)
        {
          enroll_dispatch_progress_sync (td, 0, td->completed_stages, ev.retry);
          continue;
        }

      /* Accepted scan */
      gint new_total = 0;
      if (!seen_stage && ev.samples_remaining > 0)
        {
          gint observed = (gint) ev.samples_remaining + 1;
          if (observed >= 3 && observed <= 32 && observed != td->total_stages)
            {
              td->total_stages = observed;
              new_total = observed;
            }
          seen_stage = TRUE;
        }

      if (ev.done || ev.samples_remaining == 0)
        {
          td->group_id = ev.group_id;
          td->finger_id = ev.finger_id;
          td->rc = goodix_qtee_enroll_save (td->qtee, ev.group_id, ev.finger_id);
          started = FALSE; /* enroll_save() always runs POST_ENROLL even if SAVE fails */
          if (td->rc != GOODIX_QTEE_OK)
            {
              td->ta_errno = goodix_qtee_get_last_ta_errno (td->qtee);
              break;
            }
          td->completed_stages = td->total_stages;
          break;
        }

      td->completed_stages++;
      if (td->completed_stages >= td->total_stages)
        td->completed_stages = td->total_stages - 1;
      if (td->completed_stages < 1)
        td->completed_stages = 1;

      enroll_dispatch_progress_sync (td, new_total, td->completed_stages, GOODIX_QTEE_RETRY_NONE);
    }

  if (cancel_fd >= 0)
    g_cancellable_release_fd (cancellable);

  if (started)
    {
      td->cancel_rc = goodix_qtee_enroll_cancel (td->qtee);
      if (td->cancel_rc != GOODIX_QTEE_OK)
        td->cancel_ta_errno = goodix_qtee_get_last_ta_errno (td->qtee);
    }

  g_task_return_boolean (task, td->rc == GOODIX_QTEE_OK);
}

static void
enroll_task_done (GObject      *source_object,
                  GAsyncResult *res,
                  gpointer      user_data G_GNUC_UNUSED)
{
  FpDevice *dev = FP_DEVICE (source_object);
  FpiDeviceGoodixQtee *self = FPI_DEVICE_GOODIXQTEE (dev);
  EnrollTaskData *td = g_task_get_task_data (G_TASK (res));
  FpPrint *print = NULL;
  GVariant *data;
  g_autofree gchar *desc = NULL;

  fpi_device_report_finger_status_changes (dev,
                                           FP_FINGER_STATUS_NONE,
                                           FP_FINGER_STATUS_NEEDED | FP_FINGER_STATUS_PRESENT);

  if (td->cancel_rc != GOODIX_QTEE_OK)
    goodixqtee_maybe_mark_reopen (self, td->cancel_rc, td->cancel_ta_errno);

  if (td->duplicate)
    {
      fpi_device_enroll_complete (dev, NULL,
                                  fpi_device_error_new_msg (FP_DEVICE_ERROR_DATA_DUPLICATE,
                                                            "Fingerprint already enrolled"));
      return;
    }

  if (td->rc != GOODIX_QTEE_OK)
    {
      goodixqtee_maybe_mark_reopen (self, td->rc, td->ta_errno);
      GError *err = goodixqtee_status_to_gerror (td->rc, td->ta_errno, "enroll");
      fpi_device_enroll_complete (dev, NULL, err);
      return;
    }

  fpi_device_get_enroll_data (dev, &print);
  fpi_print_set_type (print, FPI_PRINT_RAW);
  fpi_print_set_device_stored (print, TRUE);
  data = g_variant_new ("(uu)", td->group_id, td->finger_id);
  g_object_set (print,
                "fpi-data", data,
                NULL);
  if (fp_print_get_description (print) == NULL)
    {
      desc = g_strdup_printf ("goodixqtee:%u:%u", td->group_id, td->finger_id);
      g_object_set (print,
                    "description", desc,
                    NULL);
    }

  fpi_device_enroll_progress (dev, td->total_stages, NULL, NULL);
  fpi_device_enroll_complete (dev, g_object_ref (print), NULL);
}

static void
dev_enroll (FpDevice *dev)
{
  FpiDeviceGoodixQtee *self = FPI_DEVICE_GOODIXQTEE (dev);
  EnrollTaskData *td;
  g_autoptr(GTask) task = NULL;

  if (!self->qtee)
    {
      fpi_device_enroll_complete (dev, NULL, fpi_device_error_new (FP_DEVICE_ERROR_NOT_OPEN));
      return;
    }

  td = g_new0 (EnrollTaskData, 1);
  td->dev = dev;
  td->main_ctx = g_main_context_ref_thread_default ();
  td->qtee = self->qtee;
  td->total_stages = self->nr_enroll_stages > 0
                     ? self->nr_enroll_stages
                     : GOODIXQTEE_DEFAULT_ENROLL_STAGES;
  g_mutex_init (&td->prog_mu);
  g_cond_init (&td->prog_cv);

  fpi_device_report_finger_status_changes (dev,
                                           FP_FINGER_STATUS_NEEDED,
                                           FP_FINGER_STATUS_NONE);

  task = g_task_new (dev, fpi_device_get_cancellable (dev), enroll_task_done, NULL);
  g_task_set_task_data (task, td, enroll_task_data_free);
  g_task_run_in_thread (task, enroll_thread_func);
}

/* =========================================================================
 * Cancel
 * ========================================================================= */
static void
dev_cancel (FpDevice *dev)
{
  FpiDeviceGoodixQtee *self = FPI_DEVICE_GOODIXQTEE (dev);

  g_mutex_lock (&self->lock);
  if (self->qtee)
    goodix_qtee_cancel (self->qtee);
  g_mutex_unlock (&self->lock);
}

/* =========================================================================
 * GObject Boilerplate & Driver Registration
 * ========================================================================= */
static void
fpi_device_goodixqtee_init (FpiDeviceGoodixQtee *self)
{
  g_mutex_init (&self->lock);
  g_cond_init (&self->qtee_cond);
  self->nr_enroll_stages = GOODIXQTEE_DEFAULT_ENROLL_STAGES;
}

static void
fpi_device_goodixqtee_finalize (GObject *object)
{
  FpiDeviceGoodixQtee *self = FPI_DEVICE_GOODIXQTEE (object);

  goodixqtee_cancel_prewarm_idle (self);

  g_mutex_lock (&self->lock);
  if (self->qtee)
    {
      fp_info ("Finalizing Goodix QTEE device; unloading persistent TA session");
      goodix_qtee_close (self->qtee);
      self->qtee = NULL;
    }
  g_mutex_unlock (&self->lock);

  g_clear_pointer (&self->fp_dev_path, g_free);
  g_cond_clear (&self->qtee_cond);
  g_mutex_clear (&self->lock);

  G_OBJECT_CLASS (fpi_device_goodixqtee_parent_class)->finalize (object);
}

static const FpIdEntry id_table[] = {
  {
    .udev_types = FPI_DEVICE_UDEV_SUBTYPE_MISC,
    .misc_name = "goodix_fp",
  },
  { .udev_types = 0 },
};

static void
fpi_device_goodixqtee_class_init (FpiDeviceGoodixQteeClass *klass)
{
  FpDeviceClass *dev_class = FP_DEVICE_CLASS (klass);
  GObjectClass *object_class = G_OBJECT_CLASS (klass);

  object_class->finalize = fpi_device_goodixqtee_finalize;

  dev_class->id = FP_COMPONENT;
  dev_class->full_name = "Goodix QTEE Milan-F Fingerprint Sensor";
  dev_class->type = FP_DEVICE_TYPE_UDEV;
  dev_class->scan_type = FP_SCAN_TYPE_PRESS;
  dev_class->id_table = id_table;
  dev_class->nr_enroll_stages = GOODIXQTEE_DEFAULT_ENROLL_STAGES;
  dev_class->temp_hot_seconds = -1;

  dev_class->probe = dev_probe;
  dev_class->open = dev_open;
  dev_class->close = dev_close;
  dev_class->enroll = dev_enroll;
  dev_class->identify = dev_identify;
  dev_class->list = dev_list;
  dev_class->delete = dev_delete;
  dev_class->clear_storage = dev_clear_storage;
  dev_class->cancel = dev_cancel;

  fpi_device_class_auto_initialize_features (dev_class);
  dev_class->features |= FP_DEVICE_FEATURE_DUPLICATES_CHECK;
}
