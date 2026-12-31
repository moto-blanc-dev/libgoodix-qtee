/*
 * goodix_qtee_cli - Live bring-up & diagnostic CLI for Goodix Milan-F TA
 *
 * Usage:
 *   goodix_qtee_cli [--debug] [--storage-dir DIR] [--ta-dir DIR] <cmd>
 * Commands:
 *   probe        Load TA, init sensor, print device info, test reset+IRQ
 *   enumerate    List enrolled (group_id, finger_id) templates
 *   enroll       Interactive finger enrollment (saves template to TA FTS)
 *   auth         Interactive finger authentication / identification
 *   remove <id>  Remove single finger_id from group 0
 *   remove-all   Remove all enrolled fingers in group 0
 *
 * SPDX-License-Identifier: LGPL-2.1-or-later
 */

#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include <signal.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "goodix_qtee.h"

static uint64_t now_ms(void)
{
	struct timespec ts;
	if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0)
		return 0;
	return (uint64_t)ts.tv_sec * 1000ULL + (uint64_t)(ts.tv_nsec / 1000000L);
}

static goodix_qtee_t *g_ctx = NULL;

static void on_sigint(int sig)
{
	(void)sig;
	if (g_ctx)
		goodix_qtee_cancel(g_ctx);
}

static const char *retry_str(goodix_qtee_retry_t r)
{
	switch (r) {
	case GOODIX_QTEE_RETRY_NONE:          return "none";
	case GOODIX_QTEE_RETRY_GENERAL:       return "general";
	case GOODIX_QTEE_RETRY_TOO_SHORT:     return "too-short";
	case GOODIX_QTEE_RETRY_CENTER_FINGER: return "center-finger";
	case GOODIX_QTEE_RETRY_REMOVE_FINGER: return "remove-finger";
	default:                              return "unknown";
	}
}

static void usage(const char *prog)
{
	fprintf(stderr,
		"Usage: %s [--debug] [--storage-dir DIR] [--ta-dir DIR] <cmd>\n"
		"Commands:\n"
		"  probe        Load goodixfp64 TA, init sensor, show info, test reset+IRQ\n"
		"  enumerate    List enrolled templates\n"
		"  enroll       Interactive enrollment\n"
		"  auth             Interactive authentication\n"
		"  remove <id>      Remove finger_id\n"
		"  remove-all       Remove all templates in group 0\n"
		"  stress-idle [N]  Test N cycles of suspend_idle -> resume_active -> auth -> cancel + irq_reset\n",
		prog);
}

int main(int argc, char **argv)
{
	goodix_qtee_config_t cfg;
	goodix_qtee_config_default(&cfg);

	int argi = 1;
	while (argi < argc && argv[argi][0] == '-') {
		if (strcmp(argv[argi], "--debug") == 0 || strcmp(argv[argi], "-d") == 0) {
			cfg.debug = true;
			argi++;
		} else if (strcmp(argv[argi], "--storage-dir") == 0 && argi + 1 < argc) {
			cfg.storage_dir = argv[++argi];
			argi++;
		} else if (strcmp(argv[argi], "--ta-dir") == 0 && argi + 1 < argc) {
			cfg.ta_dir = argv[++argi];
			argi++;
		} else if (strcmp(argv[argi], "--help") == 0 || strcmp(argv[argi], "-h") == 0) {
			usage(argv[0]);
			return 0;
		} else {
			usage(argv[0]);
			return 2;
		}
	}

	if (argi >= argc) {
		usage(argv[0]);
		return 2;
	}
	const char *cmd = argv[argi++];

	goodix_qtee_t *ctx = NULL;
	int rc = goodix_qtee_open(&cfg, &ctx);
	if (rc != GOODIX_QTEE_OK) {
		fprintf(stderr, "goodix_qtee_open failed: %s (%d)\n",
			goodix_qtee_strerror(rc), rc);
		return 1;
	}
	g_ctx = ctx;
	signal(SIGINT, on_sigint);
	signal(SIGTERM, on_sigint);

	int exit_code = 0;

	if (strcmp(cmd, "probe") == 0) {
		goodix_qtee_info_t info;
		rc = goodix_qtee_get_info(ctx, &info);
		if (rc == GOODIX_QTEE_OK) {
			printf("chip_type:         %u\n", info.chip_type);
			printf("chip_name:         %s\n", info.chip_name);
			printf("ta_version:        %s\n", info.ta_version);
			printf("build_date:        %s\n", info.build_date);
			printf("sensor_dims:       %ux%u\n", info.sensor_rows, info.sensor_cols);
			printf("max_enroll_stages: %u\n", info.max_enroll_stages);
			printf("max_fingers:       %u\n", info.max_fingers);
			printf("swipe_enroll:      %s\n", info.swipe_enroll ? "true" : "false");
			printf("vendor_id:         ");
			for (size_t i = 0; i < sizeof(info.vendor_id); i++)
				printf("%02x", info.vendor_id[i]);
			printf("\n");
		}
		uint32_t irq_type = 0;
		rc = goodix_qtee_test_irq_reset(ctx, &irq_type);
		printf("irq_reset_test:    %s (rc=%d, irq_type=0x%08x, ta_errno=%d [%s])\n",
		       rc == GOODIX_QTEE_OK ? "OK" : "FAIL",
		       rc, irq_type,
		       goodix_qtee_get_last_ta_errno(ctx),
		       goodix_qtee_ta_strerror(goodix_qtee_get_last_ta_errno(ctx)));
		if (rc != GOODIX_QTEE_OK)
			exit_code = 1;
	} else if (strcmp(cmd, "enumerate") == 0) {
		goodix_qtee_template_t list[GOODIX_QTEE_MAX_TEMPLATES];
		size_t count = 0;
		rc = goodix_qtee_enumerate(ctx, list, GOODIX_QTEE_MAX_TEMPLATES, &count);
		if (rc != GOODIX_QTEE_OK) {
			fprintf(stderr, "enumerate failed: %s (%d, ta=%d [%s])\n",
				goodix_qtee_strerror(rc), rc,
				goodix_qtee_get_last_ta_errno(ctx),
				goodix_qtee_ta_strerror(goodix_qtee_get_last_ta_errno(ctx)));
			exit_code = 1;
		} else {
			printf("templates: %zu\n", count);
			for (size_t i = 0; i < count; i++)
				printf("  [%zu] group_id=%u finger_id=%u\n",
				       i, list[i].group_id, list[i].finger_id);
		}
	} else if (strcmp(cmd, "enroll") == 0) {
		rc = goodix_qtee_enroll_start(ctx, cfg.group_id);
		if (rc != GOODIX_QTEE_OK) {
			fprintf(stderr, "enroll_start failed: %s (%d, ta=%d [%s])\n",
				goodix_qtee_strerror(rc), rc,
				goodix_qtee_get_last_ta_errno(ctx),
				goodix_qtee_ta_strerror(goodix_qtee_get_last_ta_errno(ctx)));
			exit_code = 1;
		} else {
			printf("Place and lift finger repeatedly (Ctrl-C to cancel)...\n");
			bool saved = false;
			while (true) {
				goodix_qtee_enroll_event_t ev;
				rc = goodix_qtee_enroll_step(ctx, -1, 30000, &ev);
				if (rc != GOODIX_QTEE_OK) {
					fprintf(stderr, "enroll_step stopped: %s (%d)\n",
						goodix_qtee_strerror(rc), rc);
					goodix_qtee_enroll_cancel(ctx);
					exit_code = 1;
					break;
				}
				printf("  step: remaining=%u finger_id=%u retry=%s dup=%d ta=%d (%s) irq=0x%x\n",
				       ev.samples_remaining, ev.finger_id, retry_str(ev.retry),
				       ev.duplicate ? 1 : 0, ev.ta_errno,
				       goodix_qtee_ta_strerror(ev.ta_errno), ev.irq_type);
				if (ev.done) {
					rc = goodix_qtee_enroll_save(ctx, ev.group_id, ev.finger_id);
					if (rc == GOODIX_QTEE_OK) {
						printf("Enrolled & saved group_id=%u finger_id=%u\n",
						       ev.group_id, ev.finger_id);
						saved = true;
					} else {
						fprintf(stderr, "enroll_save failed: %s (%d)\n",
							goodix_qtee_strerror(rc), rc);
						exit_code = 1;
					}
					break;
				}
			}
			(void)saved;
		}
	} else if (strcmp(cmd, "auth") == 0) {
		rc = goodix_qtee_auth_start(ctx, cfg.group_id, 0);
		if (rc != GOODIX_QTEE_OK) {
			fprintf(stderr, "auth_start failed: %s (%d, ta=%d [%s])\n",
				goodix_qtee_strerror(rc), rc,
				goodix_qtee_get_last_ta_errno(ctx),
				goodix_qtee_ta_strerror(goodix_qtee_get_last_ta_errno(ctx)));
			exit_code = 1;
		} else {
			printf("Touch sensor to authenticate (Ctrl-C to cancel)...\n");
			goodix_qtee_auth_result_t res;
			rc = goodix_qtee_auth_wait(ctx, -1, 30000, &res);
			if (rc != GOODIX_QTEE_OK) {
				fprintf(stderr, "auth_wait failed: %s (%d)\n",
					goodix_qtee_strerror(rc), rc);
				goodix_qtee_auth_cancel(ctx);
				exit_code = 1;
			} else if (res.matched) {
				printf("MATCH: group_id=%u finger_id=%u\n", res.group_id, res.finger_id);
			} else {
				printf("NO MATCH: retry=%s ta=%d (%s) irq=0x%x\n",
				       retry_str(res.retry), res.ta_errno,
				       goodix_qtee_ta_strerror(res.ta_errno), res.irq_type);
				goodix_qtee_auth_cancel(ctx);
				exit_code = 1;
			}
		}
	} else if (strcmp(cmd, "remove") == 0) {
		if (argi >= argc) {
			fprintf(stderr, "remove requires <finger_id>\n");
			exit_code = 2;
		} else {
			uint32_t fid = (uint32_t)strtoul(argv[argi], NULL, 0);
			rc = goodix_qtee_remove(ctx, cfg.group_id, fid);
			if (rc != GOODIX_QTEE_OK) {
				fprintf(stderr, "remove(%u) failed: %s (%d)\n",
					fid, goodix_qtee_strerror(rc), rc);
				exit_code = 1;
			} else {
				printf("Removed finger_id=%u\n", fid);
			}
		}
	} else if (strcmp(cmd, "remove-all") == 0) {
		rc = goodix_qtee_remove_all(ctx, cfg.group_id);
		if (rc != GOODIX_QTEE_OK) {
			fprintf(stderr, "remove_all failed: %s (%d)\n",
				goodix_qtee_strerror(rc), rc);
			exit_code = 1;
		} else {
			printf("Removed all templates in group_id=%u\n", cfg.group_id);
		}
	} else if (strcmp(cmd, "stress-idle") == 0) {
		int cycles = 20;
		if (argi < argc)
			cycles = atoi(argv[argi]);
		if (cycles < 1)
			cycles = 1;

		uint64_t max_resume_ms = 0, sum_resume_ms = 0;
		size_t last_count = 0;

		rc = goodix_qtee_suspend_idle(ctx);
		if (rc != GOODIX_QTEE_OK) {
			fprintf(stderr, "initial suspend_idle failed: %s (%d, ta=%d [%s])\n",
				goodix_qtee_strerror(rc), rc,
				goodix_qtee_get_last_ta_errno(ctx),
				goodix_qtee_ta_strerror(goodix_qtee_get_last_ta_errno(ctx)));
			exit_code = 1;
		}

		for (int i = 0; i < cycles && exit_code == 0; i++) {
			uint64_t t0 = now_ms();
			rc = goodix_qtee_resume_active(ctx);
			uint64_t dt = now_ms() - t0;
			if (rc != GOODIX_QTEE_OK) {
				fprintf(stderr, "cycle %d/%d resume_active failed: %s (%d, ta=%d [%s])\n",
					i + 1, cycles, goodix_qtee_strerror(rc), rc,
					goodix_qtee_get_last_ta_errno(ctx),
					goodix_qtee_ta_strerror(goodix_qtee_get_last_ta_errno(ctx)));
				exit_code = 1;
				break;
			}
			sum_resume_ms += dt;
			if (dt > max_resume_ms)
				max_resume_ms = dt;

			goodix_qtee_template_t list[GOODIX_QTEE_MAX_TEMPLATES];
			size_t count = 0;
			rc = goodix_qtee_enumerate(ctx, list, GOODIX_QTEE_MAX_TEMPLATES, &count);
			if (rc != GOODIX_QTEE_OK) {
				fprintf(stderr, "cycle %d/%d enumerate failed: %s (%d, ta=%d)\n",
					i + 1, cycles, goodix_qtee_strerror(rc), rc,
					goodix_qtee_get_last_ta_errno(ctx));
				exit_code = 1;
				break;
			}
			last_count = count;

			rc = goodix_qtee_auth_start(ctx, cfg.group_id, 0);
			if (rc != GOODIX_QTEE_OK) {
				fprintf(stderr, "cycle %d/%d auth_start failed: %s (%d, ta=%d)\n",
					i + 1, cycles, goodix_qtee_strerror(rc), rc,
					goodix_qtee_get_last_ta_errno(ctx));
				exit_code = 1;
				break;
			}

			rc = goodix_qtee_auth_cancel(ctx);
			if (rc != GOODIX_QTEE_OK) {
				fprintf(stderr, "cycle %d/%d auth_cancel failed: %s (%d, ta=%d)\n",
					i + 1, cycles, goodix_qtee_strerror(rc), rc,
					goodix_qtee_get_last_ta_errno(ctx));
				exit_code = 1;
				break;
			}

			rc = goodix_qtee_suspend_idle(ctx);
			if (rc != GOODIX_QTEE_OK) {
				fprintf(stderr, "cycle %d/%d suspend_idle failed: %s (%d, ta=%d)\n",
					i + 1, cycles, goodix_qtee_strerror(rc), rc,
					goodix_qtee_get_last_ta_errno(ctx));
				exit_code = 1;
				break;
			}

			printf("  cycle %2d/%d: resume=%llums templates=%zu OK\n",
			       i + 1, cycles, (unsigned long long)dt, count);
		}

		if (exit_code == 0) {
			rc = goodix_qtee_resume_active(ctx);
			if (rc != GOODIX_QTEE_OK) {
				fprintf(stderr, "final resume_active failed: %s (%d)\n",
					goodix_qtee_strerror(rc), rc);
				exit_code = 1;
			} else {
				uint32_t irq_type = 0;
				rc = goodix_qtee_test_irq_reset(ctx, &irq_type);
				printf("stress_idle summary: %d/%d OK, avg_resume=%.1fms max_resume=%llums templates=%zu, post_idle_irq_reset=%s (irq_type=0x%08x ta=%d)\n",
				       cycles, cycles,
				       (double)sum_resume_ms / (double)cycles,
				       (unsigned long long)max_resume_ms,
				       last_count,
				       rc == GOODIX_QTEE_OK ? "OK" : "FAIL",
				       irq_type,
				       goodix_qtee_get_last_ta_errno(ctx));
				if (rc != GOODIX_QTEE_OK)
					exit_code = 1;
			}
		}
	} else {
		fprintf(stderr, "Unknown command: %s\n", cmd);
		usage(argv[0]);
		exit_code = 2;
	}

	g_ctx = NULL;
	goodix_qtee_close(ctx);
	return exit_code;
}
