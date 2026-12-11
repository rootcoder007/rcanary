# RC4194: Placement of User into Incorrect Group

- **Rule:** `RC4194`
- **Slug:** `user-controlled-role-assignment`
- **CWE:** CWE-842
- **Severity:** error
- **Precision:** medium
- **Languages:** r, python, javascript, typescript, sql

## What it reports

user creation/registration code setting role/group/is_admin from
request data, or with a privileged literal default (role = "admin");
SQL seed INSERT INTO users ... role 'admin' for non-bootstrap users
Checked here: r, python, javascript, typescript, sql.

## Reported

```
dbExecute(con, "INSERT INTO users(name, role) VALUES (?, ?)", list(b$name, b$role))
```

## Not reported

```
dbExecute(con, "INSERT INTO users(name, role) VALUES (?, 'viewer')", list(b$name))
```

## Suppress it

Put `rkanary: ignore RC4194` in a comment on the line, or on the line above.

