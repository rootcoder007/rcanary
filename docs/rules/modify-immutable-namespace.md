# RC4102: Modification of Assumed-Immutable Data (MAID)

- **Rule:** `RC4102`
- **Slug:** `modify-immutable-namespace`
- **CWE:** CWE-471
- **Severity:** warning
- **Precision:** high
- **Languages:** r, python

## What it reports

Assumed-immutable data modified: R
assignInNamespace()/unlockBinding()/assign(..., envir =
asNamespace(pkg))/`environment(f) <-` on another package's function,
lockBinding toggles; Python monkeypatching stdlib/security functions
(ssl._create_default_https_context = ssl._create_unverified_context,
hashlib/hmac/os attributes assigned); JS Object.prototype.X =,
Array.prototype.X =, or Object.defineProperty on built-ins/frozen
objects; Ruby reopening core security classes Checked here: r, python.

## Reported

```
ssl._create_default_https_context = ssl._create_unverified_context
```

## Not reported

```
ctx = ssl.create_default_context()
```

## Suppress it

Put `rcanary: ignore RC4102` in a comment on the line, or on the line above.

