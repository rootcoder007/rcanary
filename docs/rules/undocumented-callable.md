# RC7505: Callable with Insufficient Behavioral Summary

- **Rule:** `RC7505`
- **Slug:** `undocumented-callable`
- **CWE:** CWE-1117
- **Severity:** note
- **Precision:** high
- **Languages:** repo

## What it reports

exported/public function with no doc block (roxygen/Rd, docstring,
Doxygen, Javadoc/JSDoc), or doc block with no description of return
value and side effects Checked here: repo.

## Reported

```
==> NAMESPACE <==
export(fit)
==> man/other.Rd <==
\name{other}
\alias{other}
```

## Not reported

```
==> NAMESPACE <==
export(fit)
==> man/fit.Rd <==
\name{fit}
\alias{fit}
```

## Suppress it

Put `rkanary: ignore RC7505` in a comment on the line, or on the line above.

