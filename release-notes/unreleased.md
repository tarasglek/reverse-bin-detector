# Reverse Bin Detector (unreleased)

- Readiness uses a connection, not an HTTP probe, by default. Set `REVERSE_BIN_HEALTH_PATH=/` to restore the old probe or specify a warm-up endpoint.
- Apps without listener overrides use a private Unix socket directory via `resocket-uproot`, while still seeing TCP inside the app. Requires `/usr/lib/reverse-bin/resocket-uproot` and a Caddy plugin with socket-directory upstream support (`fast-ready`). Build with `-ldflags '-X main.uprootPath='` to keep TCP.
