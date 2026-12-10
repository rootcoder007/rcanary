# RC4134: Dead Code

- **Rule:** `RC4134`
- **Slug:** `unreachable-code`
- **CWE:** CWE-561
- **Severity:** note
- **Precision:** high
- **Languages:** r, c, cpp, java, javascript, typescript, python

## What it reports

R: statements after return()/stop()/abort()/next/break in the same
block (CFG unreachable nodes), if (FALSE) {...} blocks, unused
non-exported functions (no callers in package, not in NAMESPACE, not
referenced by name string). C: statements after
return/break/continue/goto in the same block; static functions with no
references. Checked here: r, c, cpp, java, javascript, typescript,
python.

## Reported

```
f <- function(x) { return(x); log(x) }
```

## Not reported

```
f <- function(x) { log(x) }
```

## Suppress it

Put `rcanary: ignore RC4134` in a comment on the line, or on the line above.

