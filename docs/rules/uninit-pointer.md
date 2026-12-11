# RC5137: Access of Uninitialized Pointer

- **Rule:** `RC5137`
- **Slug:** `uninit-pointer`
- **CWE:** CWE-824
- **Severity:** error
- **Precision:** high
- **Languages:** c, cpp

## What it reports

local pointer declared without initializer and dereferenced, freed or
passed on a CFG path where no assignment dominates the use Checked
here: c, cpp.

## Reported

```
char *p; if (c) p = malloc(n); free(p);
```

## Not reported

```
char *p = NULL; if (c) p = malloc(n); free(p);
```

## Suppress it

Put `rkanary: ignore RC5137` in a comment on the line, or on the line above.

