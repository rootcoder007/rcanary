# RC4032: Improper Handling of Unicode Encoding

- **Rule:** `RC4032`
- **Slug:** `normalize-after-validate`
- **CWE:** CWE-176
- **Severity:** warning
- **Precision:** medium
- **Languages:** r, python, javascript, typescript

## What it reports

Unicode normalisation applied after a validation guard on the same
value (CFG order): stringi::stri_trans_nfc/nfkc/stri_trans_general,
Python unicodedata.normalize, JS .normalize(), Java
Normalizer.normalize; or case folding (tolower/casefold/lower()) after
the check Checked here: r, python, javascript, typescript.

## Reported

```
stopifnot(!grepl("/", u)); u <- stringi::stri_trans_nfkc(u)
```

## Not reported

```
u <- stringi::stri_trans_nfkc(u); stopifnot(!grepl("/", u))
```

## Suppress it

Put `rkanary: ignore RC4032` in a comment on the line, or on the line above.

