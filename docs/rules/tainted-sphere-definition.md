# RC4161: External Influence of Sphere Definition

- **Rule:** `RC4161`
- **Slug:** `tainted-sphere-definition`
- **CWE:** CWE-673
- **Severity:** warning
- **Precision:** medium
- **Languages:** r, python

## What it reports

taint: untrusted source -> calls that define trust boundaries: R
.libPaths(), Sys.setenv(PATH=, R_LIBS=, LD_LIBRARY_PATH=), setwd(),
options(repos=); C chroot(), setenv("PATH"/"LD_PRELOAD"), umask();
Python sys.path.insert/os.environ["PATH"]; Shell export PATH from
input Checked here: r, python.

## Reported

```
.libPaths(c(Sys.getenv("PLUGIN_LIB"), .libPaths()))
```

## Not reported

```
.libPaths(c(tools::R_user_dir("app", "data"), .libPaths()))
```

## Suppress it

Put `rcanary: ignore RC4161` in a comment on the line, or on the line above.

