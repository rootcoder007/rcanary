# RC7036: Insufficient Psychological Acceptability

- **Rule:** `RC7036`
- **Slug:** `docs-advise-disabling-security`
- **CWE:** CWE-655
- **Severity:** note
- **Precision:** low
- **Languages:** text, markdown

## What it reports

documentation or install instructions telling users to turn a
protection off: curl -k/--insecure, httr config(ssl_verifypeer = 0),
pip --trusted-host, git -c http.sslVerify=false, chmod 777, setenforce
0, --no-verify/--no-check-certificate, R_LIBS writable system dirs,
disabling signature checks (gpgcheck=0) Checked here: text, markdown.

## Reported

```
If install fails, run: options(download.file.method = "wget", download.file.extra = "--no-check-certificate")
```

## Not reported

```
If install fails, check that your CA certificates are current.
```

## Precision

This rule is a heuristic: it matches a pattern in one file (or names across files) and cannot see types, data flow or intent, so it will report some correct code and miss some defects. Treat a finding as a prompt for review.

## Suppress it

Put `rkanary: ignore RC7036` in a comment on the line, or on the line above.

