# RC4225: Synchronous Access of Remote Resource without Timeout

- **Rule:** `RC4225`
- **Slug:** `remote-call-no-timeout`
- **CWE:** CWE-1088
- **Severity:** warning
- **Precision:** medium
- **Languages:** r, python, go

## What it reports

synchronous remote calls with no timeout or infinite timeout: R
httr::GET/POST without timeout(), httr2 without req_timeout, curl
handle without timeout/connecttimeout, url()/download.file when
options(timeout=) unset or Inf, socketConnection(timeout=Inf); Python
requests.* without timeout=; libcurl easy handle without
CURLOPT_TIMEOUT; Java URLConnection without setReadTimeout; Go
http.Client{} without Timeout Checked here: r, python, go.

## Reported

```
resp <- httr::GET(u)
```

## Not reported

```
resp <- httr::GET(u, httr::timeout(10))
```

## Suppress it

Put `rcanary: ignore RC4225` in a comment on the line, or on the line above.

