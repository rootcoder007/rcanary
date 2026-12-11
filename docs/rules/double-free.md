# RC5064: Double Free

- **Rule:** `RC5064`
- **Slug:** `double-free`
- **CWE:** CWE-415
- **Severity:** error
- **Precision:** medium
- **Languages:** c, cpp

## What it reports

C: two free()/R_Free()/Free()/delete calls on the same identifier in
one function with no intervening assignment to that identifier on the
path (lexer + straight-line/branch scan), incl. free in a loop body of
a loop-invariant pointer Checked here: c, cpp.

## Reported

```
free(buf); if (err) { free(buf); return R_NilValue; }
```

## Not reported

```
free(buf); buf = NULL; if (err) return R_NilValue;
```

## Suppress it

Put `rkanary: ignore RC5064` in a comment on the line, or on the line above.

