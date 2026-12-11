# RC6806: Variable Extraction Error

- **Rule:** `RC6806`
- **Slug:** `variable-extraction`
- **CWE:** CWE-621
- **Severity:** error
- **Precision:** high
- **Languages:** r, php, python

## What it reports

PHP extract($_GET|$_POST|$_REQUEST|$_COOKIE|$_FILES) without
EXTR_SKIP/EXTR_PREFIX_*, parse_str() with one argument; R
list2env(<request data>, envir = environment()/globalenv()) or
assign(<tainted name>, ...); Python
globals()/locals()/vars().update(request.*) Checked here: r, php,
python.

## Reported

```
list2env(req$args, envir = environment())
```

## Not reported

```
n <- req$args$n; q <- req$args$q
```

## Suppress it

Put `rkanary: ignore RC6806` in a comment on the line, or on the line above.

