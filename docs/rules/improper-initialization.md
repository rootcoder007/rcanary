# RC5098: Improper Initialization

- **Rule:** `RC5098`
- **Slug:** `improper-initialization`
- **CWE:** CWE-665
- **Severity:** warning
- **Precision:** medium
- **Languages:** c, cpp

## What it reports

C/C++: local variable or malloc buffer read on a CFG path before any
assignment/memset (incl. struct passed by address to a function before
init, realloc growth read); R: variable read on a path where it was
assigned only in one if branch (codetools-style), vector("list")
elements used as non-NULL; Python mutable default argument (def
f(x=[])) Checked here: c, cpp.

## Reported

```
int n; if (ok) n = 3; return n;
```

## Not reported

```
int n = 0; if (ok) n = 3; return n;
```

## Suppress it

Put `rcanary: ignore RC5098` in a comment on the line, or on the line above.

