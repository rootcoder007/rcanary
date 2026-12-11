# RC4117: Trapdoor

- **Rule:** `RC4117`
- **Slug:** `backdoor-compare`
- **CWE:** CWE-510
- **Severity:** error
- **Precision:** medium
- **Languages:** r, python, javascript, typescript, java, php, c, cpp

## What it reports

An equality comparison between untrusted input (request data, readline,
commandArgs, function args named user|pass|token|key) and a string
literal inside an if() that guards an auth/privilege branch or returns
TRUE. Checked here: r, python, javascript, typescript, java, php, c,
cpp.

## Reported

```
if (input$pass == "letmein42") grant_admin()
```

## Not reported

```
if (isTRUE(sodium::password_verify(stored_hash, input$pass))) grant_admin()
```

## Suppress it

Put `rkanary: ignore RC4117` in a comment on the line, or on the line above.

