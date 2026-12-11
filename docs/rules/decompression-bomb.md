# RC4086: Improper Handling of Highly Compressed Data (Data Amplification)

- **Rule:** `RC4086`
- **Slug:** `decompression-bomb`
- **CWE:** CWE-409
- **Severity:** warning
- **Precision:** medium
- **Languages:** r

## What it reports

Taint (request objects incl. shiny input$x$datapath, commandArgs,
download.file destination of a tainted URL) ->
unzip()/untar()/memDecompress()/gzcon()/gzfile()+readLines/readBin/zip::unzip,
with no prior unzip(list=TRUE) or untar(list=TRUE) size sum check,
file.size bound, or readBin n= bound Checked here: r.

## Reported

```
unzip(input$upload$datapath, exdir = d)
```

## Not reported

```
unzip("bundled.zip", exdir = d)
```

## Suppress it

Put `rkanary: ignore RC4086` in a comment on the line, or on the line above.

