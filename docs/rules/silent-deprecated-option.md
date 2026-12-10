# RC4093: Obsolete Feature in UI

- **Rule:** `RC4093`
- **Slug:** `silent-deprecated-option`
- **CWE:** CWE-448
- **Severity:** note
- **Precision:** medium
- **Languages:** r

## What it reports

Obsolete option silently accepted: parameter documented as
deprecated/defunct/ignored (roxygen @param text, docstring, man page,
argparse help containing 'deprecated') whose body has no
.Deprecated()/lifecycle::deprecate_warn()/warning()/warnings.warn(DeprecationWarning)/console.warn
when it is supplied Checked here: r.

## Reported

```
#' @param insecure Deprecated, ignored.
f <- function(x, insecure = NULL) g(x)
```

## Not reported

```
#' @param insecure Deprecated, ignored.
f <- function(x, insecure = NULL) { if (!is.null(insecure)) .Deprecated(msg = "insecure is ignored"); g(x) }
```

## Suppress it

Put `rcanary: ignore RC4093` in a comment on the line, or on the line above.

