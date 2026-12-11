# RC4090: Unrestricted Upload of File with Dangerous Type

- **Rule:** `RC4090`
- **Slug:** `upload-dangerous-type`
- **CWE:** CWE-434
- **Severity:** error
- **Precision:** medium
- **Languages:** r

## What it reports

Shiny/plumber upload taint: input$<id>$datapath or $name (and plumber
req body files) ->
source()/sys.source()/load()/readRDS()/dyn.load()/Rcpp::sourceCpp(),
or file.copy()/file.rename()/writeBin() destination under www/ or
addResourcePath dir using the client-supplied $name Checked here: r.

## Reported

```
file.copy(input$f$datapath, file.path("www", input$f$name))
```

## Not reported

```
file.copy(input$f$datapath, file.path(tempdir(), paste0(openssl::rand_bytes(8), ".csv")))
```

## Suppress it

Put `rkanary: ignore RC4090` in a comment on the line, or on the line above.

