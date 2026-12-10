# RC6026: Missing Handler

- **Rule:** `RC6026`
- **Slug:** `missing-error-handler`
- **CWE:** CWE-431
- **Severity:** note
- **Precision:** medium
- **Languages:** javascript, typescript

## What it reports

Missing handler: JS promise chains with .then() and no .catch() that
are not awaited inside try; Node server entrypoint with no
process.on('unhandledRejection'|'uncaughtException') and no framework
error middleware (Express app without 4-arg (err, req, res, next)
handler); Java web.xml with no <error-page> for java.lang.Throwable /
Spring app with no @ControllerAdvice; C socket servers that write() to
sockets with neither signal(SIGPIPE, SIG_IGN) nor
MSG_NOSIGNAL/SO_NOSIGPIPE; Python asyncio.create_task result never
awaited and no exception handler Checked here: javascript, typescript.

## Reported

```
fetchUser(id).then(render);
```

## Not reported

```
fetchUser(id).then(render).catch(report);
```

## Suppress it

Put `rcanary: ignore RC6026` in a comment on the line, or on the line above.

