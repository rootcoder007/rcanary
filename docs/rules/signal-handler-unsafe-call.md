# RC5078: Signal Handler Use of a Non-reentrant Function

- **Rule:** `RC5078`
- **Slug:** `signal-handler-unsafe-call`
- **CWE:** CWE-479, CWE-828
- **Severity:** warning
- **Precision:** medium
- **Languages:** c, cpp

## What it reports

Resolve handler name passed to signal(SIG*, h) or
sa_handler/sa_sigaction = h; flag calls inside h's body to
non-async-signal-safe functions (malloc, free, printf family, Rprintf,
REprintf, Rf_*, exit, syslog, new/delete). Checked here: c, cpp.

## Reported

```
void h(int s) { Rprintf("stop\n"); }
void setup(void) { signal(SIGINT, h); }
```

## Not reported

```
volatile sig_atomic_t stop = 0;
void h(int s) { stop = 1; }
void setup(void) { signal(SIGINT, h); }
```

## Suppress it

Put `rkanary: ignore RC5078` in a comment on the line, or on the line above.

