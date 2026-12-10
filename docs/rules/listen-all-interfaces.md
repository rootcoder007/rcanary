# RC4202: Improper Restriction of Communication Channel to Intended Endpoints

- **Rule:** `RC4202`
- **Slug:** `listen-all-interfaces`
- **CWE:** CWE-923
- **Severity:** warning
- **Precision:** medium
- **Languages:** python, javascript, typescript, r

## What it reports

aggregate of message-origin-unchecked (CWE-940),
postmessage-wildcard-target (CWE-941), permissive-cors (CWE-942), plus
servers bound to all interfaces: plumber pr_run/run(host="0.0.0.0"),
shiny runApp(host="0.0.0.0"), httpuv::startServer("0.0.0.0"), C bind()
to INADDR_ANY Checked here: python, javascript, typescript, r.

## Reported

```
server.listen(8080, "0.0.0.0")
```

## Not reported

```
server.listen(8080, "127.0.0.1")
```

## Suppress it

Put `rcanary: ignore RC4202` in a comment on the line, or on the line above.

