# RC4241: Improper Neutralization of Formula Elements in a CSV File

- **Rule:** `RC4241`
- **Slug:** `csv-formula-injection`
- **CWE:** CWE-1236
- **Severity:** warning
- **Precision:** medium
- **Languages:** r, python

## What it reports

taint: untrusted data (shiny input, plumber/httr request, commandArgs,
file contents) reaches
write.csv/write.table/readr::write_csv/data.table::fwrite/openxlsx::write.xlsx
(R), csv.writer.writerow/DataFrame.to_csv (Python), CSV writers
(Java/JS) without neutralising leading = + - @ tab CR Checked here: r,
python.

## Reported

```
write.csv(data.frame(name = input$name), f)
```

## Not reported

```
write.csv(data.frame(name = sub("^[=+@-]", "'", input$name)), f)
```

## Suppress it

Put `rcanary: ignore RC4241` in a comment on the line, or on the line above.

