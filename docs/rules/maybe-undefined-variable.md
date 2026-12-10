# RC4098: Use of Uninitialized Variable

- **Rule:** `RC4098`
- **Slug:** `maybe-undefined-variable`
- **CWE:** CWE-457
- **Severity:** warning
- **Precision:** medium
- **Languages:** r

## What it reports

R: using cfg.R reaching definitions, a local symbol read at a node
where at least one CFG path from function entry has no definition and
the name is not a formal, a package object, a base/imported function,
or defined in an enclosing scope (e.g. assigned only inside one if
branch); C needs a compiler (-Wmaybe-uninitialized), lexer cannot type
locals Checked here: r.

## Reported

```
f <- function(x) { if (x > 0) y <- 1; y * 2 }
```

## Not reported

```
f <- function(x) { y <- 0; if (x > 0) y <- 1; y * 2 }
```

## Suppress it

Put `rcanary: ignore RC4098` in a comment on the line, or on the line above.

