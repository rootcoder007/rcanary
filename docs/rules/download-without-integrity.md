# RC4110: Download of Code Without Integrity Check

- **Rule:** `RC4110`
- **Slug:** `download-without-integrity`
- **CWE:** CWE-494, CWE-669
- **Severity:** error
- **Precision:** medium
- **Languages:** r, bash, dockerfile

## What it reports

R: source(<URL literal or url()>), devtools::source_url()/source_gist()
without sha1=, download.file(u, f) followed by
source(f)/install.packages(f, repos = NULL)/system(f)/sourceCpp(f)
with no tools::md5sum/digest/openssl hash comparison on f;
install.packages(repos = "http://..."). Shell/Dockerfile/CI: curl|wget
piped to sh/bash/python; ADD http... without checksum. Python:
exec(requests.get(u).text). Checked here: r, bash, dockerfile.

## Reported

```
source("https://example.org/setup.R")
```

## Not reported

```
f <- tempfile(); download.file(u, f); stopifnot(tools::md5sum(f) == expected); source(f)
```

## Suppress it

Put `rcanary: ignore RC4110` in a comment on the line, or on the line above.

