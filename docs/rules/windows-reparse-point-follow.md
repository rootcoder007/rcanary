# RC5170: Insecure Operation on Windows Junction / Mount Point

- **Rule:** `RC5170`
- **Slug:** `windows-reparse-point-follow`
- **CWE:** CWE-1386
- **Severity:** warning
- **Precision:** low
- **Languages:** c, cpp

## What it reports

File operations on paths in user-writable shared locations
(GetTempPath, %TEMP%, %ProgramData%, C:\\Windows\\Temp) via
CreateFile/DeleteFile/MoveFileEx/SetFileSecurity without
FILE_FLAG_OPEN_REPARSE_POINT or reparse-point check; R
unlink(recursive=TRUE)/file.copy on Sys.getenv("TEMP") paths in
privileged code. Checked here: c, cpp.

## Reported

```
DeleteFileW(path_in_programdata);
```

## Not reported

```
HANDLE h = CreateFileW(path_in_programdata, DELETE, 0, NULL, OPEN_EXISTING, FILE_FLAG_OPEN_REPARSE_POINT, NULL);
```

## Precision

This rule is a heuristic: it matches a pattern in one file (or names across files) and cannot see types, data flow or intent, so it will report some correct code and miss some defects. Treat a finding as a prompt for review.

## Suppress it

Put `rkanary: ignore RC5170` in a comment on the line, or on the line above.

