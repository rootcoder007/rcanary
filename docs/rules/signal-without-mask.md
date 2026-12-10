# RC5068: Dangerous Signal Handler not Disabled During Sensitive Operations

- **Rule:** `RC5068`
- **Slug:** `signal-without-mask`
- **CWE:** CWE-432
- **Severity:** note
- **Precision:** medium
- **Languages:** c, cpp

## What it reports

C: signal() with a handler other than SIG_IGN/SIG_DFL (no masking
during handler), or sigaction() where the struct's sa_mask is never
set via sigemptyset/sigfillset/sigaddset in the function, for handlers
that share globals with other handlers Checked here: c, cpp.

## Reported

```
signal(SIGTERM, cleanup); signal(SIGINT, cleanup);
```

## Not reported

```
struct sigaction sa = {0}; sigemptyset(&sa.sa_mask); sa.sa_handler = cleanup; sigaction(SIGTERM, &sa, NULL);
```

## Suppress it

Put `rcanary: ignore RC5068` in a comment on the line, or on the line above.

