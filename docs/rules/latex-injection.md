# RC4018: Improper Neutralization of Macro Symbols

- **Rule:** `RC4018`
- **Slug:** `latex-injection`
- **CWE:** CWE-152
- **Severity:** warning
- **Precision:** medium
- **Languages:** r

## What it reports

Taint: untrusted source (request data input$/req$, commandArgs,
Sys.getenv, readline; Python request.*/sys.argv; JS req.*; Java
getParameter) -> LaTeX/macro output without escaping:
writeLines()/cat() into a .tex file, knitr::asis_output(),
kableExtra::kbl(escape = FALSE), xtable print(sanitize.text.function =
identity), Python jinja2 LaTeX templates with autoescape off;
sanitizer Hmisc::latexTranslate/knitr escaping. Also RC1008 for C
macros compiled at run time Checked here: r.

## Reported

```
kableExtra::kbl(df_from_upload, format = "latex", escape = FALSE)
```

## Not reported

```
kableExtra::kbl(df_from_upload, format = "latex")
```

## Suppress it

Put `rkanary: ignore RC4018` in a comment on the line, or on the line above.

