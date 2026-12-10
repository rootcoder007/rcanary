# RC7708: Use of Unmaintained Third Party Components

- **Rule:** `RC7708`
- **Slug:** `unmaintained-dependency`
- **CWE:** CWE-1104
- **Severity:** warning
- **Precision:** low
- **Languages:** dcf, json, text, toml

## What it reports

dependency archived on CRAN/yanked/deprecated on npm/PyPI, upstream
repo archived, or no release for > 3 years (registry metadata via
R/sca.R) Checked here: dcf, json, text, toml.

## Reported

```
Package: demo
Imports: rgdal
```

## Not reported

```
Package: demo
Imports: sf
```

## Suppress it

Put `rcanary: ignore RC7708` in a comment on the line, or on the line above.

