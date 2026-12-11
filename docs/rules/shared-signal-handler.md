# RC5139: Signal Handler Function Associated with Multiple Signals

- **Rule:** `RC5139`
- **Slug:** `shared-signal-handler`
- **CWE:** CWE-831
- **Severity:** warning
- **Precision:** medium
- **Languages:** c, cpp

## What it reports

same handler function registered via signal()/sigaction() for two or
more signals while its body writes non-volatile sig_atomic_t-free
globals or sigaction sa_mask does not block the other signals Checked
here: c, cpp.

## Reported

```
signal(SIGHUP, h); signal(SIGTERM, h);
```

## Not reported

```
signal(SIGHUP, on_hup); signal(SIGTERM, on_term);
```

## Suppress it

Put `rkanary: ignore RC5139` in a comment on the line, or on the line above.

