# RC5088: Call to Non-ubiquitous API

- **Rule:** `RC5088`
- **Slug:** `non-portable-api`
- **CWE:** CWE-589
- **Severity:** note
- **Precision:** low
- **Languages:** c, cpp

## What it reports

C/C++: calls to platform-specific functions (fork, sigaction, mmap,
dlopen, getpwuid, strsep, strndup, memmem, timegm, getline, alloca,
_beginthread, CreateProcess, GetModuleFileName) not enclosed by
#ifdef/#if guarding _WIN32/__unix__/__APPLE__/HAVE_*; R: shell(),
shell.exec(), readRegistry(), Sys.junction(), system("ls"...) without
a .Platform$OS.type / Sys.info()["sysname"] check; DESCRIPTION OS_type
absent. Checked here: c, cpp.

## Reported

```
pid_t p = fork();
```

## Not reported

```
#ifndef _WIN32
pid_t p = fork();
#endif
```

## Precision

This rule is a heuristic: it matches a pattern in one file (or names across files) and cannot see types, data flow or intent, so it will report some correct code and miss some defects. Treat a finding as a prompt for review.

## Suppress it

Put `rkanary: ignore RC5088` in a comment on the line, or on the line above.

