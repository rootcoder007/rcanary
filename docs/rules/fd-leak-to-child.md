# RC5062: Exposure of File Descriptor to Unintended Control Sphere

- **Rule:** `RC5062`
- **Slug:** `fd-leak-to-child`
- **CWE:** CWE-403
- **Severity:** note
- **Precision:** medium
- **Languages:** c, cpp

## What it reports

C: in a translation unit that calls
fork()/vfork()/exec*()/posix_spawn()/system()/popen(),
open()/socket()/accept() without O_CLOEXEC/SOCK_CLOEXEC/FD_CLOEXEC
fcntl, or fopen() mode without "e", for descriptors not closed before
the exec Checked here: c, cpp.

## Reported

```
int fd = open(key_path, O_RDONLY); if (fork() == 0) execvp(cmd, argv);
```

## Not reported

```
int fd = open(key_path, O_RDONLY | O_CLOEXEC); if (fork() == 0) execvp(cmd, argv);
```

## Suppress it

Put `rcanary: ignore RC5062` in a comment on the line, or on the line above.

