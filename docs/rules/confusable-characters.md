# RC4207: Insufficient Visual Distinction of Homoglyphs Presented to User

- **Rule:** `RC4207`
- **Slug:** `confusable-characters`
- **CWE:** CWE-1007
- **Severity:** warning
- **Precision:** medium
- **Languages:** dcf, *

## What it reports

mixed-script or confusable characters (Unicode confusables table) in
identifiers, URLs, hostnames and dependency names (DESCRIPTION
Imports, package.json, requirements); bidi control characters in
source Checked here: dcf, *.

## Reported

```
Package: demo
Imports: dpIyr
```

## Not reported

```
Package: demo
Imports: dplyr
```

## Suppress it

Put `rcanary: ignore RC4207` in a comment on the line, or on the line above.

