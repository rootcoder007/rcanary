# RC5095: Improper Validation of Function Hook Arguments

- **Rule:** `RC5095`
- **Slug:** `hook-argument-unvalidated`
- **CWE:** CWE-622
- **Severity:** warning
- **Precision:** low
- **Languages:** c, cpp

## What it reports

hook installation (DetourAttach, MH_CreateHook, SetWindowsHookEx,
dlsym(RTLD_NEXT, ...) interposer defining a libc/syscall symbol,
ftrace/kprobe handlers) where the hook function dereferences, copies
or length-uses its pointer/size parameters before any NULL/range check
Checked here: c, cpp.

## Reported

```
static int (*real_open)(const char *, int, ...);
int open(const char *p, int f, ...) { log_len(strlen(p)); return real_open(p, f); }
void init(void) { real_open = dlsym(RTLD_NEXT, "open"); }
```

## Not reported

```
static int (*real_open)(const char *, int, ...);
int open(const char *p, int f, ...) { if (p) log_len(strnlen(p, 4096)); return real_open(p, f); }
void init(void) { real_open = dlsym(RTLD_NEXT, "open"); }
```

## Precision

This rule is a heuristic: it matches a pattern in one file (or names across files) and cannot see types, data flow or intent, so it will report some correct code and miss some defects. Treat a finding as a prompt for review.

## Suppress it

Put `rkanary: ignore RC5095` in a comment on the line, or on the line above.

