# RC7714: Compilation with Insufficient Warnings or Errors

- **Rule:** `RC7714`
- **Slug:** `weak-compiler-warnings`
- **CWE:** CWE-1127
- **Severity:** warning
- **Precision:** high
- **Languages:** make, rust

## What it reports

src/Makevars(.win) PKG_CFLAGS/PKG_CXXFLAGS containing -w or blanket
-Wno-*, CMake without -Wall/-Wextra, Rust #![allow(warnings)], CI
build steps without warnings enabled (no -Wall/-Werror, R CMD check
without --as-cran) Checked here: make, rust.

## Reported

```
PKG_CFLAGS = -w
```

## Not reported

```
PKG_CFLAGS = -Wall
```

## Suppress it

Put `rkanary: ignore RC7714` in a comment on the line, or on the line above.

