# RC4033: Improper Handling of Case Sensitivity

- **Rule:** `RC4033`
- **Slug:** `case-sensitive-denylist`
- **CWE:** CWE-178
- **Severity:** warning
- **Precision:** medium
- **Languages:** r, python, javascript, typescript

## What it reports

Case-sensitive comparison of a tainted filename extension, host, scheme
or header name against a lowercase literal list in a
denylist/allowlist guard: R %in%/==/endsWith without
tolower()/casefold(); Python in/== without .lower(); JS includes/===
without toLowerCase() Checked here: r, python, javascript, typescript.

## Reported

```
if (tools::file_ext(f) %in% c("exe", "sh")) stop("blocked")
```

## Not reported

```
if (tolower(tools::file_ext(f)) %in% c("exe", "sh")) stop("blocked")
```

## Suppress it

Put `rkanary: ignore RC4033` in a comment on the line, or on the line above.

