# RC4156: Reliance on File Name or Extension of Externally-Supplied File

- **Rule:** `RC4156`
- **Slug:** `upload-trusts-extension`
- **CWE:** CWE-646
- **Severity:** warning
- **Precision:** medium
- **Languages:** r, python

## What it reports

upload handling branches on client-supplied name or type: shiny
input$f$name with tools::file_ext()/grepl("\\.ext$") or input$f$type
deciding parser/storage/serving; Flask file.filename.endswith /
file.content_type; multer originalname/mimetype; PHP
$_FILES[..]["name"|"type"]; no content sniff (magic bytes, mime::guess
on content, readBin header check) Checked here: r, python.

## Reported

```
if (tools::file_ext(input$f$name) == "rds") readRDS(input$f$datapath)
```

## Not reported

```
x <- tryCatch(read.csv(input$f$datapath), error = function(e) NULL)
```

## Suppress it

Put `rcanary: ignore RC4156` in a comment on the line, or on the line above.

