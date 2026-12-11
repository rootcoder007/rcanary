# RC4626: Use of Function with Inconsistent Implementations

- **Rule:** `RC4626`
- **Slug:** `platform-inconsistent-call`
- **CWE:** CWE-474
- **Severity:** note
- **Precision:** medium
- **Languages:** r, c, cpp

## What it reports

C: calls with platform-divergent behaviour: strerror_r,
basename/dirname (may modify arg), realpath(p, NULL), vfork, signal,
alloca, strndup/stpcpy/memmem/getline on Windows, _snprintf, setenv on
Windows, long as 64-bit on Windows; R: shell()/shell.exec(),
file.symlink(), Sys.chmod()/Sys.umask() (no-op on Windows),
parallel::mclapply (serial on Windows), Sys.setlocale literal names,
system() vs system2 quoting, without a .Platform$OS.type branch
Checked here: r, c, cpp.

## Reported

```
parallel::mclapply(xs, f, mc.cores = 4)
```

## Not reported

```
if (.Platform$OS.type == "windows") lapply(xs, f) else parallel::mclapply(xs, f, mc.cores = 4)
```

## Suppress it

Put `rkanary: ignore RC4626` in a comment on the line, or on the line above.

