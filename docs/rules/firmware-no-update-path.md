# RC7711: Firmware Not Updateable

- **Rule:** `RC7711`
- **Slug:** `firmware-no-update-path`
- **CWE:** CWE-1277
- **Severity:** note
- **Precision:** low
- **Languages:** repo

## What it reports

Firmware project (linker *.ld, platformio.ini, Kconfig, Zephyr/ESP-IDF
manifests) with no update path: no DFU/OTA/bootloader component
(mcuboot, esp_ota_*, dfu, swupdate) referenced anywhere in sources or
build config. Checked here: repo.

## Reported

```
[env:board]
platform = espressif32
```

## Not reported

```
==> platformio.ini <==
[env:board]
==> src/ota_update.c <==
void ota_update(void) {}
```

## Precision

This rule is a heuristic: it matches a pattern in one file (or names across files) and cannot see types, data flow or intent, so it will report some correct code and miss some defects. Treat a finding as a prompt for review.

## Suppress it

Put `rkanary: ignore RC7711` in a comment on the line, or on the line above.

