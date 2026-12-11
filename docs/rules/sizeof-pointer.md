# RC5073: Use of sizeof() on a Pointer Type

- **Rule:** `RC5073`
- **Slug:** `sizeof-pointer`
- **CWE:** CWE-467
- **Severity:** warning
- **Precision:** medium
- **Languages:** c, cpp

## What it reports

C: sizeof(p) used as a size argument
(malloc/calloc/realloc/memset/memcpy/memmove/strncpy/snprintf/fread/fwrite/R_alloc)
where p is declared in the same function or parameter list as a
pointer (T *p, T p[] parameter), and p is not char** style intent
(sizeof(p) vs sizeof(*p)) Checked here: c, cpp.

## Reported

```
void f(double *x, int n) { memset(x, 0, sizeof(x)); }
```

## Not reported

```
void f(double *x, int n) { memset(x, 0, (size_t) n * sizeof *x); }
```

## Suppress it

Put `rkanary: ignore RC5073` in a comment on the line, or on the line above.

