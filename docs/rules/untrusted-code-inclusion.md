# RC4188: Inclusion of Functionality from Untrusted Control Sphere

- **Rule:** `RC4188`
- **Slug:** `untrusted-code-inclusion`
- **CWE:** CWE-829
- **Severity:** error
- **Precision:** medium
- **Languages:** r, c, cpp, python, yaml

## What it reports

code loaded from outside the repo/trust boundary: R
source(url)/source(tainted)/devtools::source_url/eval(parse(url())),
dyn.load(tainted), install_github() without pinned SHA; C dlopen()
with non-literal or relative path; Python importlib/__import__ with
tainted name; curl | sh; GitHub Actions uses: owner/action@branch (not
SHA) Checked here: r, c, cpp, python, yaml.

## Reported

```
source(input$script)
```

## Not reported

```
source(system.file("scripts", "setup.R", package = "app"))
```

## Suppress it

Put `rcanary: ignore RC4188` in a comment on the line, or on the line above.

