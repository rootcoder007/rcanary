# RC6020: Insufficient UI Warning of Dangerous Operations

- **Rule:** `RC6020`
- **Slug:** `security-warning-suppressed`
- **CWE:** CWE-357
- **Severity:** warning
- **Precision:** high
- **Languages:** python, r, javascript, typescript, java

## What it reports

Security warnings suppressed or downgraded so the user never sees them:
urllib3.disable_warnings(),
warnings.filterwarnings/simplefilter("ignore") with
InsecureRequestWarning/ category omitted around TLS calls, requests
verify=False combined with warning suppression; R
suppressWarnings()/suppressMessages() wrapping download.file/curl/httr
calls with TLS or signature options; Node NODE_NO_WARNINGS=1 with
NODE_TLS_REJECT_UNAUTHORIZED=0; security events logged at debug/trace
level (logger.debug containing
'verification|certificate|signature|insecure') Checked here: python,
r, javascript, typescript, java.

## Reported

```
urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
```

## Not reported

```
requests.get(url, verify=True)
```

## Suppress it

Put `rkanary: ignore RC6020` in a comment on the line, or on the line above.

