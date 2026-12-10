# RC6021: Trust of System Event Data

- **Rule:** `RC6021`
- **Slug:** `unverified-event-source`
- **CWE:** CWE-360
- **Severity:** warning
- **Precision:** medium
- **Languages:** javascript, typescript

## What it reports

Event data trusted without verifying its source: JS
addEventListener("message", h)/onmessage where h never reads
event.origin (or compares it with ===/includes against a literal list)
before acting; synthetic-event trust without event.isTrusted for
security actions; Win32 WndProc handling WM_TIMER (callback address in
lParam), WM_COPYDATA or registered messages without checking the
sender (GetWindowThreadProcessId) Checked here: javascript,
typescript.

## Reported

```
window.addEventListener("message", e => eval(e.data.code))
```

## Not reported

```
window.addEventListener("message", e => { if (e.origin === trusted) handle(e.data); })
```

## Suppress it

Put `rcanary: ignore RC6021` in a comment on the line, or on the line above.

