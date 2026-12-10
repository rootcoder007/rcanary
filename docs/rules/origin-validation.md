# RC6014: Origin Validation Error

- **Rule:** `RC6014`
- **Slug:** `origin-validation`
- **CWE:** CWE-346, CWE-940
- **Severity:** warning
- **Precision:** medium
- **Languages:** javascript, typescript

## What it reports

Origin checks missing or wildcard: window.addEventListener('message',
h) where h does not read event.origin; websocket handlers (httpuv
onWSOpen, ws 'connection') not checking Origin header; CORS
Access-Control-Allow-Origin * with credentials true; reflecting
request Origin into ACAO. Checked here: javascript, typescript.

## Reported

```
window.addEventListener("message", e => run(e.data))
```

## Not reported

```
window.addEventListener("message", e => { if (e.origin === "https://app.example.org") run(e.data); })
```

## Suppress it

Put `rcanary: ignore RC6014` in a comment on the line, or on the line above.

