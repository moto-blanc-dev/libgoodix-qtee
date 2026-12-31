# libgoodix-qtee

Standalone C11 userspace library (`libgoodix_qtee.a` + `goodix_qtee_cli`) and `libfprint` driver (`goodixqtee`) for the Goodix Milan-F (`goodixfp64`) capacitive side-mounted fingerprint sensor over Qualcomm TEE (QTEE / MINK / SHMBridge) on **Motorola Razr Fold (`blanc` / SM8845)**.

## Layout

- `libgoodix_qtee/`: Standalone C11 QTEE MINK transport, listeners, Goodix fingerprint TA client, and CLI tool
- `libfprint-driver/goodixqtee.c`: `libfprint` driver implementation backed by `libgoodix_qtee.a`
- `systemd/10-blanc.conf`: `fprintd.service.d` drop-in allowing access to `/dev/goodix_fp` and `/dev/tee0`

## Building

```bash
make -C libgoodix_qtee CC=aarch64-linux-gnu-gcc AR=aarch64-linux-gnu-ar
```

See [moto-blanc-dev/pkgbuilds](https://github.com/moto-blanc-dev/pkgbuilds) (`libfprint-moto-blanc`) for Arch Linux `aarch64` packaging.
