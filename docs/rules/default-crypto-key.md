# RC8048: Use of Default Cryptographic Key

- **Rule:** `RC8048`
- **Slug:** `default-crypto-key`
- **CWE:** CWE-1394
- **Severity:** error
- **Precision:** high
- **Languages:** r, python, javascript, typescript, go

## What it reports

Key-named values set to default/well-known literals (all-zero or
repeated bytes, 0123456789abcdef, sample keys from docs, "secret",
"changeme") or env lookups with literal key fallback
(Sys.getenv("*KEY*", unset = "..."), process.env.KEY || "..."); HDL
key registers reset to non-zero constant. Checked here: r, python,
javascript, typescript, go.

## Reported

```
key <- Sys.getenv("APP_KEY", unset = "0123456789abcdef")
```

## Not reported

```
key <- Sys.getenv("APP_KEY"); if (!nzchar(key)) stop("APP_KEY is not set")
```

## Suppress it

Put `rcanary: ignore RC8048` in a comment on the line, or on the line above.

