# RC5093: Multiple Binds to the Same Port

- **Rule:** `RC5093`
- **Slug:** `socket-reuseport`
- **CWE:** CWE-605
- **Severity:** warning
- **Precision:** medium
- **Languages:** c, cpp, python, go

## What it reports

setsockopt(..., SOL_SOCKET, SO_REUSEPORT, ...) on a listening socket;
on Windows SO_REUSEADDR without SO_EXCLUSIVEADDRUSE; Python
sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEPORT, 1); Go
net.ListenConfig Control setting SO_REUSEPORT Checked here: c, cpp,
python, go.

## Reported

```
setsockopt(s, SOL_SOCKET, SO_REUSEPORT, &one, sizeof one);
```

## Not reported

```
setsockopt(s, SOL_SOCKET, SO_EXCLUSIVEADDRUSE, &one, sizeof one);
```

## Suppress it

Put `rcanary: ignore RC5093` in a comment on the line, or on the line above.

