# RC5081: Use of Hard-coded, Security-relevant Constants

- **Rule:** `RC5081`
- **Slug:** `numeric-security-constant`
- **CWE:** CWE-547
- **Severity:** note
- **Precision:** medium
- **Languages:** c, cpp

## What it reports

C/C++: numeric octal mode literals in
open/creat/chmod/fchmod/mkdir/umask (use S_I* macros); literal
key/IV/salt lengths passed to crypto APIs (RAND_bytes(buf, 8), EVP key
len literals). R: openssl::rand_bytes()/sodium::random() with literal
size < 16 for key/salt/nonce-named targets; Sys.chmod modes given as
literals in multiple places. Checked here: c, cpp.

## Reported

```
chmod(path, 0600);
```

## Not reported

```
chmod(path, S_IRUSR | S_IWUSR);
```

## Suppress it

Put `rkanary: ignore RC5081` in a comment on the line, or on the line above.

