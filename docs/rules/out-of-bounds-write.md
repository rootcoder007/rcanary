# RC5130: Out-of-bounds Write

- **Rule:** `RC5130`
- **Slug:** `out-of-bounds-write`
- **CWE:** CWE-787
- **Severity:** error
- **Precision:** medium
- **Languages:** c, cpp

## What it reports

aggregate of gets/unbounded-copy/unbounded-sprintf plus: loop bound i
<= n storing into a[i], memcpy/strncpy/memset length > sizeof(dst),
writes to INTEGER(x)[i]/REAL(x)[i]/RAW(x)[i] with i not compared
against XLENGTH(x) Checked here: c, cpp.

## Reported

```
for (i = 0; i <= n; i++) REAL(out)[i] = 0;
```

## Not reported

```
for (i = 0; i < n; i++) REAL(out)[i] = 0;
```

## Suppress it

Put `rkanary: ignore RC5130` in a comment on the line, or on the line above.

