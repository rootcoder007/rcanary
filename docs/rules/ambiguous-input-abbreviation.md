# RC6028: Multiple Interpretations of UI Input

- **Rule:** `RC6028`
- **Slug:** `ambiguous-input-abbreviation`
- **CWE:** CWE-450
- **Severity:** note
- **Precision:** medium
- **Languages:** python

## What it reports

Ambiguous interpretation of input: Python argparse.ArgumentParser
without allow_abbrev=False when it defines options sharing a prefix
(e.g. --no-verify and --no-verify-host); R partial matching of `$` on
option lists/config lists and of function arguments (calls passing
abbreviated argument names), match.arg(several.ok=TRUE) on security
choices; Go flag names differing only by prefix Checked here: python.

## Reported

```
p = argparse.ArgumentParser(); p.add_argument("--no-verify"); p.add_argument("--no-verify-host")
```

## Not reported

```
p = argparse.ArgumentParser(allow_abbrev=False); p.add_argument("--no-verify"); p.add_argument("--no-verify-host")
```

## Suppress it

Put `rkanary: ignore RC6028` in a comment on the line, or on the line above.

