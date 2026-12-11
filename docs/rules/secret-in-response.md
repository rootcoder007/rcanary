# RC4043: Insertion of Sensitive Information Into Sent Data

- **Rule:** `RC4043`
- **Slug:** `secret-in-response`
- **CWE:** CWE-201
- **Severity:** warning
- **Precision:** medium
- **Languages:** r, python, javascript, typescript

## What it reports

A secret-named identifier or Sys.getenv()/os.environ/process.env secret
placed in a URL query string (paste0(url, "?key=", api_key);
f"...?token={t}") where it lands in logs and proxies, or a whole
environment/session dump (Sys.getenv(), os.environ, process.env,
sessionInfo(), req object) returned in a plumber/Flask/Express
response body Checked here: r, python, javascript, typescript.

## Reported

```
httr::GET(paste0(base, "?api_key=", Sys.getenv("API_KEY")))
```

## Not reported

```
httr::GET(base, httr::add_headers(Authorization = paste("Bearer", Sys.getenv("API_KEY"))))
```

## Suppress it

Put `rkanary: ignore RC4043` in a comment on the line, or on the line above.

