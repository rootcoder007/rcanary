# RC5057: Symbolic Name not Mapping to Correct Object

- **Rule:** `RC5057`
- **Slug:** `squattable-named-object`
- **CWE:** CWE-386
- **Severity:** warning
- **Precision:** medium
- **Languages:** c, cpp, csharp

## What it reports

Squattable named OS objects:
CreateMutex/CreateEvent/CreateSemaphore/CreateFileMapping/CreateNamedPipe
with a literal name (esp. "Global\\") and NULL security attributes,
without checking GetLastError()==ERROR_ALREADY_EXISTS; POSIX
shm_open/sem_open/mq_open with a literal "/name" and O_CREAT but no
O_EXCL; Unix socket bound at a fixed path in /tmp Checked here: c,
cpp, csharp.

## Reported

```
h = CreateMutexA(NULL, FALSE, "Global\\MyAppLock");
```

## Not reported

```
h = CreateMutexA(&sa_owner_only, FALSE, "Global\\MyAppLock"); if (GetLastError() == ERROR_ALREADY_EXISTS) fail();
```

## Suppress it

Put `rcanary: ignore RC5057` in a comment on the line, or on the line above.

