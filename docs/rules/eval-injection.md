# RC1002: Untrusted input is evaluated as R code

- **Rule:** `RC1002`
- **Slug:** `eval-injection`
- **CWE:** CWE-95, CWE-94
- **Severity:** error
- **Precision:** high
- **Languages:** r, python, javascript, typescript, php

## What it reports

A value derived from an untrusted source is passed to eval(),
evalq(), or as the template of glue::glue(), glue::glue_data() or
stringr::str_glue(), which evaluate the braces as R code.

## Reported

```
eval(parse(text = readline()))
```

## Not reported

```
eval(quote(1 + 1))
```

## Suppress it

Put `rkanary: ignore RC1002` in a comment on the line, or on the line above.

