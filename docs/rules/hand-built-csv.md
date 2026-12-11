# RC4012: Improper Neutralization of Value Delimiters

- **Rule:** `RC4012`
- **Slug:** `hand-built-csv`
- **CWE:** CWE-142
- **Severity:** warning
- **Precision:** medium
- **Languages:** r, python

## What it reports

Taint: untrusted source (request data input$/req$, commandArgs,
Sys.getenv, readline; Python request.*/sys.argv; JS req.*; Java
getParameter) -> a hand-built delimited record written to a
file/connection: writeLines()/cat(file=) of paste(...,
sep=","|";"|"\t")/paste(collapse=); Python f.write(",".join(...)); JS
fs.write(arr.join(",")); sanitizer:
write.csv/readr::write_csv/data.table::fwrite/csv.writer (quoting
writers) Checked here: r, python.

## Reported

```
cat(paste(input$a, input$b, sep = ","), file = f, append = TRUE)
```

## Not reported

```
write.table(data.frame(a = input$a, b = input$b), f, sep = ",", append = TRUE, col.names = FALSE)
```

## Suppress it

Put `rkanary: ignore RC4012` in a comment on the line, or on the line above.

