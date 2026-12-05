# Fan control

Lanrith uses firmware-managed cooling by default. Omit `hardware.fancontrol` or set `enabled: false` for these boards. The installed image then omits the fancontrol worker and service.

Software cooling selects a board by name with `hardware.fancontrol: {enabled: true, board: …}`. The builder looks up its qualified native configuration, installs it as `/etc/fancontrol`, verifies it with the Debian package and enables `fancontrol.service`. Each board configuration fixes the sensor and PWM mappings, temperatures and calibrated limits. Changing those values requires rebuilding the image.

The catalogue currently contains no qualified software-controlled boards. Generation rejects unknown boards and the former arbitrary sensor and fan mappings. Adding a board requires physical results for normal operation, sensor loss and a stalled fan. The package’s configuration check also succeeds against absent hardware. [Trial results](runtime-trial-results.md#fan-control-and-serial-access)
