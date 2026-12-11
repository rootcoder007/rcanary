# RC5077: NULL Pointer Dereference

- **Rule:** `RC5077`
- **Slug:** `unchecked-null-return`
- **CWE:** CWE-476, CWE-690
- **Severity:** warning
- **Precision:** medium
- **Languages:** c, cpp

## What it reports

C: result of
malloc/calloc/realloc/strdup/fopen/getenv/strchr/strstr/R_ExternalPtrAddr/dlsym/R_GetCCallable/Rf_findVarInFrame-like
lookups dereferenced (->, [, *, passed to str*/mem*/fprintf) with no
NULL comparison of that identifier between assignment and use Checked
here: c, cpp.

## Reported

```
Obj *o = (Obj *) R_ExternalPtrAddr(xp); return Rf_ScalarInteger(o->n);
```

## Not reported

```
Obj *o = (Obj *) R_ExternalPtrAddr(xp); if (o == NULL) Rf_error("object was freed"); return Rf_ScalarInteger(o->n);
```

## Suppress it

Put `rkanary: ignore RC5077` in a comment on the line, or on the line above.

