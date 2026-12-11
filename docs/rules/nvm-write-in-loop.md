# RC5174: Improper Write Handling in Limited-write Non-Volatile Memories

- **Rule:** `RC5174`
- **Slug:** `nvm-write-in-loop`
- **CWE:** CWE-1246
- **Severity:** warning
- **Precision:** low
- **Languages:** c, cpp

## What it reports

Writes to flash/EEPROM APIs (EEPROM.write/put, eeprom_write_byte/block,
HAL_FLASH_Program, nvs_set_*, FLASH_ProgramWord) inside loops or
periodic callbacks/timers with no wear-leveling layer or change check
(read-compare-before-write). Checked here: c, cpp.

## Reported

```
void loop() { for(;;){ EEPROM.write(0, counter++); delay(1000); } }
```

## Not reported

```
void loop() { for(;;){ if (EEPROM.read(0) != counter) EEPROM.update(0, counter); delay(1000); } }
```

## Precision

This rule is a heuristic: it matches a pattern in one file (or names across files) and cannot see types, data flow or intent, so it will report some correct code and miss some defects. Treat a finding as a prompt for review.

## Suppress it

Put `rkanary: ignore RC5174` in a comment on the line, or on the line above.

