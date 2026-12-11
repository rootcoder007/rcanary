# RC5102: Operation on a Resource after Expiration or Release

- **Rule:** `RC5102`
- **Slug:** `use-after-release`
- **CWE:** CWE-672
- **Severity:** error
- **Precision:** high
- **Languages:** c, cpp, r

## What it reports

C/C++: pointer used (deref, passed, returned) after
free()/R_Free/delete on a CFG path; FILE* after fclose; fd after
close; R_ExternalPtrAddr used after R_ClearExternalPtr; R: connection
used after close(), DBI connection/result after
dbDisconnect/dbClearResult Checked here: c, cpp, r.

## Reported

```
free(buf); n = strlen(buf);
```

## Not reported

```
n = strlen(buf); free(buf); buf = NULL;
```

## Suppress it

Put `rkanary: ignore RC5102` in a comment on the line, or on the line above.

