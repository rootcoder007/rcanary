# RC3005: system() runs a non-literal command

- **Rule:** `RC3005`
- **Slug:** `c-command-injection`
- **CWE:** CWE-78
- **Severity:** error
- **Precision:** medium
- **Languages:** c

## What it reports

system() or popen() is called with a command that is not a literal, so
the data reaches a shell.

## Reported

```
void f(char *cmd) { system(cmd); }
```

## Not reported

```
void f(void) { system("ls"); }
```

## Suppress it

Put `rkanary: ignore RC3005` in a comment on the line, or on the line above.

