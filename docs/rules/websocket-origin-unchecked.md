# RC4251: Missing Origin Validation in WebSockets

- **Rule:** `RC4251`
- **Slug:** `websocket-origin-unchecked`
- **CWE:** CWE-1385
- **Severity:** warning
- **Precision:** high
- **Languages:** go, javascript, typescript, r

## What it reports

WebSocket servers accepting connections without checking Origin: R
httpuv::startServer onWSOpen/call without reading HTTP_ORIGIN; Node
ws.Server without verifyClient; Go websocket.Upgrader{CheckOrigin:
func(...) bool { return true }}; Python websockets.serve without
origins=. Checked here: go, javascript, typescript, r.

## Reported

```
up := websocket.Upgrader{CheckOrigin: func(r *http.Request) bool { return true }}
```

## Not reported

```
up := websocket.Upgrader{CheckOrigin: func(r *http.Request) bool { return r.Header.Get("Origin") == allowed }}
```

## Suppress it

Put `rcanary: ignore RC4251` in a comment on the line, or on the line above.

