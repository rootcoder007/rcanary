# RC5116: Mismatched Memory Management Routines

- **Rule:** `RC5116`
- **Slug:** `mismatched-dealloc`
- **CWE:** CWE-762
- **Severity:** error
- **Precision:** high
- **Languages:** c, cpp

## What it reports

allocator/deallocator mismatch on the same pointer:
malloc/calloc/realloc/strdup -> delete/delete[]; new -> free; new[] ->
delete; R_Calloc/Calloc -> free; malloc -> R_Free/Free;
R_alloc/S_alloc (R-managed, freed by vmaxset/gc) -> free/R_Free;
g_malloc -> free Checked here: c, cpp.

## Reported

```
double *x = (double *) R_alloc(n, sizeof(double)); free(x);
```

## Not reported

```
double *x = R_Calloc(n, double); R_Free(x);
```

## Suppress it

Put `rcanary: ignore RC5116` in a comment on the line, or on the line above.

