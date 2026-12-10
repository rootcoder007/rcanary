# RC4609: Execution with Unnecessary Privileges

- **Rule:** `RC4609`
- **Slug:** `elevated-command`
- **CWE:** CWE-250
- **Severity:** warning
- **Precision:** high
- **Languages:** r, c, cpp

## What it reports

R: system()/system2()/pipe() whose command literal starts with sudo, su
-c, doas, pkexec, or system2("sudo", ...). C: setuid(0)/seteuid(0)
literal. Checked here: r, c, cpp.

## Reported

```
system("sudo apt-get install -y libssl-dev")
```

## Not reported

```
stop("install libssl-dev with your package manager")
```

## Suppress it

Put `rcanary: ignore RC4609` in a comment on the line, or on the line above.

