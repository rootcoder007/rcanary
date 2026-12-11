# RC4254: Use of Default Password

- **Rule:** `RC4254`
- **Slug:** `default-password`
- **CWE:** CWE-1393
- **Severity:** error
- **Precision:** high
- **Languages:** r, python, javascript, typescript

## What it reports

Password-named variables/arguments/config keys assigned default
dictionary literals, or Sys.getenv("*PASSWORD*", unset = <literal>) /
os.getenv("*PASSWORD*", "<literal>"). Checked here: r, python,
javascript, typescript.

## Reported

```
pw <- Sys.getenv("DB_PASSWORD", unset = "admin")
```

## Not reported

```
pw <- Sys.getenv("DB_PASSWORD"); if (!nzchar(pw)) stop("DB_PASSWORD is not set")
```

## Suppress it

Put `rkanary: ignore RC4254` in a comment on the line, or on the line above.

