# RC1010: TLS certificate verification is disabled

- **Rule:** `RC1010`
- **Slug:** `tls-verification-off`
- **CWE:** CWE-295, CWE-297, CWE-599
- **Severity:** error
- **Precision:** high
- **Languages:** r

## What it reports

ssl_verifypeer or ssl_verifyhost is set to 0, which disables
certificate validation for the request.

## Reported

```
httr::config(ssl_verifypeer = 0)
```

## Not reported

```
httr::config(ssl_verifypeer = 1)
```

## Suppress it

Put `rcanary: ignore RC1010` in a comment on the line, or on the line above.

