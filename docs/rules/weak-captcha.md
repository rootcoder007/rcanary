# RC4187: Guessable CAPTCHA

- **Rule:** `RC4187`
- **Slug:** `weak-captcha`
- **CWE:** CWE-804
- **Severity:** warning
- **Precision:** low
- **Languages:** r, html

## What it reports

CAPTCHA built from tiny literal sets (sample(1:10, 2) arithmetic),
answer sent to client (hidden input, cookie, JS variable), or answer
generated with non-crypto RNG Checked here: r, html.

## Reported

```
tags$input(type = "hidden", name = "cap", value = answer)
```

## Not reported

```
session$userData$captcha <- answer
```

## Precision

This rule is a heuristic: it matches a pattern in one file (or names across files) and cannot see types, data flow or intent, so it will report some correct code and miss some defects. Treat a finding as a prompt for review.

## Suppress it

Put `rkanary: ignore RC4187` in a comment on the line, or on the line above.

