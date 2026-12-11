# RC5135: Untrusted Pointer Dereference

- **Rule:** `RC5135`
- **Slug:** `untrusted-pointer-deref`
- **CWE:** CWE-822
- **Severity:** error
- **Precision:** medium
- **Languages:** c, cpp

## What it reports

dereference of a pointer whose value comes from outside: integer from
input cast to pointer, R_ExternalPtrAddr() used without
R_ExternalPtrTag/NULL check, pointer fields read from file/socket
structs, Type3InputBuffer Checked here: c, cpp.

## Reported

```
T *p = (T *) R_ExternalPtrAddr(x); n = p->n;
```

## Not reported

```
if (R_ExternalPtrTag(x) != tag || !R_ExternalPtrAddr(x)) Rf_error("bad pointer");
```

## Suppress it

Put `rkanary: ignore RC5135` in a comment on the line, or on the line above.

