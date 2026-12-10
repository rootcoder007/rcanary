# RC5051: Signal Handler Race Condition

- **Rule:** `RC5051`
- **Slug:** `unsafe-signal-handler`
- **CWE:** CWE-364
- **Severity:** warning
- **Precision:** medium
- **Languages:** c, cpp

## What it reports

C: function registered via signal(SIGx, h) or
sa.sa_handler/sa_sigaction = h; scan body of h for
non-async-signal-safe calls
(malloc/free/printf/fprintf/Rprintf/REprintf/Rf_error/error/exit/stdio/longjmp,
any R API) Checked here: c, cpp.

## Reported

```
static void h(int s) { Rprintf("caught %d\n", s); }
void install(void) { signal(SIGINT, h); }
```

## Not reported

```
static volatile sig_atomic_t hit = 0;
static void h(int s) { hit = 1; }
void install(void) { signal(SIGINT, h); }
```

## Suppress it

Put `rcanary: ignore RC5051` in a comment on the line, or on the line above.

