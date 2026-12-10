# RC4623: Untrusted Search Path

- **Rule:** `RC4623`
- **Slug:** `untrusted-search-path`
- **CWE:** CWE-426
- **Severity:** error
- **Precision:** medium
- **Languages:** r, c, cpp

## What it reports

R: taint source -> Sys.setenv(PATH=, R_LIBS=, LD_LIBRARY_PATH=),
.libPaths(), dyn.load(), library.dynam(lib.loc=), library(lib.loc=),
loadNamespace(lib.loc=), source(chdir) dir; C:
setenv("PATH"/"LD_LIBRARY_PATH"/"LD_PRELOAD", non-literal) or dlopen()
of a non-literal path Checked here: r, c, cpp.

## Reported

```
.libPaths(c(Sys.getenv("MYPKG_LIB"), .libPaths()))
```

## Not reported

```
lib <- normalizePath(file.path(tools::R_user_dir("mypkg"), "lib"), mustWork = TRUE); .libPaths(c(lib, .libPaths()))
```

## Suppress it

Put `rcanary: ignore RC4623` in a comment on the line, or on the line above.

