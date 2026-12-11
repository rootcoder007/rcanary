# RC4236: Excessive Use of Self-Modifying Code

- **Rule:** `RC4236`
- **Slug:** `self-modifying-code`
- **CWE:** CWE-1123
- **Severity:** warning
- **Precision:** medium
- **Languages:** r, c, cpp

## What it reports

code that rewrites code at run time: R body(f) <-, formals(f) <-,
assignInNamespace, unlockBinding + assign, trace() in package code; C
mprotect/VirtualProtect with PROT_EXEC|PROT_WRITE, writes into
function memory; Python monkeypatching module attributes (setattr(mod,
...)); JS Function()/prototype patching of builtins Checked here: r,
c, cpp.

## Reported

```
assignInNamespace("f", my_f, ns = "stats")
```

## Not reported

```
my_f <- function(x) stats::median(x)
```

## Suppress it

Put `rkanary: ignore RC4236` in a comment on the line, or on the line above.

