# RC5028: Creation of chroot Jail Without Changing Working Directory

- **Rule:** `RC5028`
- **Slug:** `chroot-without-chdir`
- **CWE:** CWE-243
- **Severity:** error
- **Precision:** medium
- **Languages:** c, cpp

## What it reports

C lexer: file/function contains chroot( call and no chdir( call after
it in the same function body (brace-balanced scan). Checked here: c,
cpp.

## Reported

```
chroot(dir); /* no chdir */
```

## Not reported

```
if (chroot(dir) != 0 || chdir("/") != 0) error("jail");
```

## Suppress it

Put `rkanary: ignore RC5028` in a comment on the line, or on the line above.

