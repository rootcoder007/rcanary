# RC4074: Cleartext Storage of Sensitive Information in GUI

- **Rule:** `RC4074`
- **Slug:** `password-in-textinput`
- **CWE:** CWE-317, CWE-549
- **Severity:** warning
- **Precision:** high
- **Languages:** r

## What it reports

shiny::textInput()/textAreaInput() whose inputId or label matches
password|passwd|secret|token|api.?key. Checked here: r.

## Reported

```
textInput("password", "Password")
```

## Not reported

```
passwordInput("password", "Password")
```

## Suppress it

Put `rcanary: ignore RC4074` in a comment on the line, or on the line above.

