# RC5104: Use of Potentially Dangerous Function

- **Rule:** `RC5104`
- **Slug:** `dangerous-function`
- **CWE:** CWE-676
- **Severity:** warning
- **Precision:** high
- **Languages:** c, cpp

## What it reports

existing RC3001 gets, RC3002 strcpy/strcat, RC3003 sprintf, RC3006
mktemp/tmpnam; extend call table with vsprintf, scanf/sscanf/fscanf
with unbounded %s/%[, strtok, alloca, atoi/atol (no error check),
memcpy/memmove with non-constant size from input, setjmp/longjmp in
C++ Checked here: c, cpp.

## Reported

```
sscanf(buf, "%s", name);
```

## Not reported

```
sscanf(buf, "%63s", name);
```

## Suppress it

Put `rkanary: ignore RC5104` in a comment on the line, or on the line above.

