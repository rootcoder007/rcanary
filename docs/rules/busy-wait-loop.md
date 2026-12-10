# RC4199: Improper Restriction of Power Consumption

- **Rule:** `RC4199`
- **Slug:** `busy-wait-loop`
- **CWE:** CWE-920
- **Severity:** note
- **Precision:** medium
- **Languages:** r, c, cpp, java, javascript, typescript

## What it reports

busy-wait loops (while(!cond){} / repeat polling file.exists/flag with
no Sys.sleep/usleep/nanosleep), Android WakeLock.acquire() without
timeout/release, setInterval with < 50 ms period Checked here: r, c,
cpp, java, javascript, typescript.

## Reported

```
while (!file.exists(lock)) {}
```

## Not reported

```
while (!file.exists(lock)) Sys.sleep(0.5)
```

## Suppress it

Put `rcanary: ignore RC4199` in a comment on the line, or on the line above.

