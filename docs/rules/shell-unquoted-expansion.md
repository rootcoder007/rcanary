# RC6801: Improper Neutralization of Whitespace

- **Rule:** `RC6801`
- **Slug:** `shell-unquoted-expansion`
- **CWE:** CWE-156
- **Severity:** warning
- **Precision:** high
- **Languages:** bash

## What it reports

Shell scripts in the repo (configure, cleanup, tools/*.sh, inst/*.sh,
CI run: blocks): unquoted parameter expansion $var/${var} used as a
command argument outside [[ ]] and assignments (ShellCheck SC2086); R:
RC1001 for whitespace splitting in system() strings Checked here:
bash.

## Reported

```
rm -rf $BUILD_DIR/tmp
```

## Not reported

```
rm -rf "$BUILD_DIR/tmp"
```

## Suppress it

Put `rcanary: ignore RC6801` in a comment on the line, or on the line above.

