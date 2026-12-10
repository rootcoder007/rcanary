# RC7027: Exposure of Core Dump File to an Unauthorized Control Sphere

- **Rule:** `RC7027`
- **Slug:** `core-dump-exposure`
- **CWE:** CWE-528
- **Severity:** warning
- **Precision:** medium
- **Languages:** dockerfile, bash, c, cpp, repo

## What it reports

Committed core files (core, core.[0-9]*, *.core, vgcore.*, *.dmp,
*.mdmp) in the repo or package build; C/C++ setrlimit(RLIMIT_CORE,
...) raising the limit or prctl(PR_SET_DUMPABLE, 1) in a process
holding secrets; Dockerfile/scripts with ulimit -c unlimited. Checked
here: dockerfile, bash, c, cpp, repo.

## Reported

```
RUN echo "ulimit -c unlimited" >> /etc/profile
```

## Not reported

```
RUN echo "ulimit -c 0" >> /etc/profile
```

## Suppress it

Put `rcanary: ignore RC7027` in a comment on the line, or on the line above.

