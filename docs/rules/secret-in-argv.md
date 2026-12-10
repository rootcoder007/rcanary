# RC4608: Invocation of Process Using Visible Sensitive Information

- **Rule:** `RC4608`
- **Slug:** `secret-in-argv`
- **CWE:** CWE-214
- **Severity:** warning
- **Precision:** medium
- **Languages:** r, c, cpp

## What it reports

R: system()/system2()/processx::run()/sys::exec_wait() where the
command or args vector contains an identifier or Sys.getenv() name
matching
(?i)pass(word|wd)?|secret|token|api_?key|private_?key|credential or a
literal flag --password=/-p<value>/-u user:pass; C:
execv/execl/execvp/system/popen argv built with such identifiers.
Suggest stdin, env= or a file with 0600 mode Checked here: r, c, cpp.

## Reported

```
system2("curl", c("-u", paste0(user, ":", Sys.getenv("PASSWORD")), url))
```

## Not reported

```
system2("curl", c("--netrc-file", netrc, url))
```

## Suppress it

Put `rcanary: ignore RC4608` in a comment on the line, or on the line above.

