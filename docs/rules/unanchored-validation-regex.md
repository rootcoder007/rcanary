# RC4040: Incorrect Regular Expression

- **Rule:** `RC4040`
- **Slug:** `unanchored-validation-regex`
- **CWE:** CWE-185, CWE-625, CWE-777
- **Severity:** warning
- **Precision:** medium
- **Languages:** r

## What it reports

AST shape: grepl()/regexpr()/stringr::str_detect() with a literal regex
(fixed not TRUE) used as a guard in if(!...) stop()/return() or
stopifnot(), where the pattern has no leading ^ or no trailing $; also
an unescaped '.' between word characters (e.g. "example.com") in such
a guard Checked here: r.

## Reported

```
if (!grepl("[a-z0-9]+", id)) stop("bad id")
```

## Not reported

```
if (!grepl("^[a-z0-9]+$", id)) stop("bad id")
```

## Suppress it

Put `rcanary: ignore RC4040` in a comment on the line, or on the line above.

