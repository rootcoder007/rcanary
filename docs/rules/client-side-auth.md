# RC6029: Use of Client-Side Authentication

- **Rule:** `RC6029`
- **Slug:** `client-side-auth`
- **CWE:** CWE-603
- **Severity:** error
- **Precision:** medium
- **Languages:** javascript, typescript

## What it reports

client-side JS (www/, inst/htmlwidgets, static/, public/) compares a
password/token/pin variable to a string literal or sets a
logged-in/admin flag without a server round-trip (no
fetch/XHR/Shiny.setInputValue to an auth endpoint) Checked here:
javascript, typescript.

## Reported

```
if (pw.value === "s3cret") { showAdmin(); }
```

## Not reported

```
fetch("/login", { method: "POST", body: new FormData(form) }).then(showAdminIfAllowed);
```

## Suppress it

Put `rcanary: ignore RC6029` in a comment on the line, or on the line above.

