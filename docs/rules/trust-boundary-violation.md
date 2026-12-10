# RC4112: Trust Boundary Violation

- **Rule:** `RC4112`
- **Slug:** `trust-boundary-violation`
- **CWE:** CWE-501
- **Severity:** warning
- **Precision:** medium
- **Languages:** r, python, java, javascript, typescript

## What it reports

Taint: request data (input$, req$, request$, session$clientData; Flask
request.*, Express req.*, servlet getParameter) assigned without
validation into trusted stores: session$userData$*, options(),
Sys.setenv(), Java session.setAttribute(), Flask session[...], Express
req.session.*. Checked here: r, python, java, javascript, typescript.

## Reported

```
session$userData$role <- input$role
```

## Not reported

```
session$userData$role <- lookup_role(session$user)
```

## Suppress it

Put `rcanary: ignore RC4112` in a comment on the line, or on the line above.

