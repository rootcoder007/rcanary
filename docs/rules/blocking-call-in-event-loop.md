# RC4248: Use of Blocking Code in Single-threaded, Non-blocking Context

- **Rule:** `RC4248`
- **Slug:** `blocking-call-in-event-loop`
- **CWE:** CWE-1322
- **Severity:** warning
- **Precision:** medium
- **Languages:** javascript, typescript, r, python

## What it reports

Blocking calls inside event-loop handlers: R
Sys.sleep/download.file/system()/httr::GET (sync) inside
plumber/httpuv/later/shiny observe/render bodies without
promises/future; Node fs.*Sync/execSync/pbkdf2Sync inside request
handlers; Python time.sleep/requests.* inside async def. Checked here:
javascript, typescript, r, python.

## Reported

```
app.get("/", (q,r) => r.send(fs.readFileSync(f)))
```

## Not reported

```
app.get("/", async (q,r) => r.send(await fs.promises.readFile(f)))
```

## Suppress it

Put `rcanary: ignore RC4248` in a comment on the line, or on the line above.

