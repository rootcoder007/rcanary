# RC4624: Uncontrolled Search Path Element

- **Rule:** `RC4624`
- **Slug:** `relative-search-path-element`
- **CWE:** CWE-427
- **Severity:** warning
- **Precision:** medium
- **Languages:** r, c, cpp

## What it reports

R: .libPaths()/Sys.setenv(PATH=) containing "." or "" or a relative
path element, or dyn.load()/library.dynam() with a relative literal
path; C: dlopen()/LoadLibrary()/LoadLibraryA() with a bare file name
(no '/' or '\\'), or execlp/execvp/popen/system of a bare command name
in setuid/privileged context Checked here: r, c, cpp.

## Reported

```
Sys.setenv(PATH = paste(".", Sys.getenv("PATH"), sep = .Platform$path.sep))
```

## Not reported

```
Sys.setenv(PATH = paste(R.home("bin"), Sys.getenv("PATH"), sep = .Platform$path.sep))
```

## Suppress it

Put `rkanary: ignore RC4624` in a comment on the line, or on the line above.

