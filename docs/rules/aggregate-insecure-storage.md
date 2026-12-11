# RC4201: Insecure Storage of Sensitive Information

- **Rule:** `RC4201`
- **Slug:** `aggregate-insecure-storage`
- **CWE:** CWE-922
- **Severity:** warning
- **Precision:** medium
- **Languages:** javascript, typescript

## What it reports

aggregate of secret-to-shared-storage (CWE-921),
plaintext-credential-storage (b05 CWE-522), RC1006, RC1013, plus
secret files created without mode 0600 (Sys.chmod/umask missing) and
localStorage.setItem of token-named values Checked here: javascript,
typescript.

## Reported

```
localStorage.setItem("token", t)
```

## Not reported

```
sessionStore.set(t)
```

## Suppress it

Put `rkanary: ignore RC4201` in a comment on the line, or on the line above.

