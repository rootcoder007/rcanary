# RC4228: Excessive Reliance on Global Variables

- **Rule:** `RC4228`
- **Slug:** `global-variable-reliance`
- **CWE:** CWE-1108
- **Severity:** note
- **Precision:** medium
- **Languages:** r, python

## What it reports

R <<-, assign(..., envir = globalenv()/.GlobalEnv), options() used as
state; C/C++ non-static mutable globals; Python `global` statements;
flag per package above N uses Checked here: r, python.

## Reported

```
counter <<- counter + 1
```

## Not reported

```
state$counter <- state$counter + 1
```

## Suppress it

Put `rcanary: ignore RC4228` in a comment on the line, or on the line above.

