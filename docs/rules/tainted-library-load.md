# RC4605: Process Control

- **Rule:** `RC4605`
- **Slug:** `tainted-library-load`
- **CWE:** CWE-114, CWE-706
- **Severity:** error
- **Precision:** medium
- **Languages:** r, c, cpp

## What it reports

R taint -> dyn.load(), library.dynam(),
library()/require()/loadNamespace()/requireNamespace() with
character.only = TRUE,
Sys.setenv(LD_LIBRARY_PATH|LD_PRELOAD|DYLD_*|PATH); C:
dlopen()/LoadLibrary*() with non-literal path Checked here: r, c, cpp.

## Reported

```
dyn.load(Sys.getenv('MYLIB'))
```

## Not reported

```
dyn.load(system.file('libs', 'mylib.so', package = 'pkg'))
```

## Suppress it

Put `rcanary: ignore RC4605` in a comment on the line, or on the line above.

