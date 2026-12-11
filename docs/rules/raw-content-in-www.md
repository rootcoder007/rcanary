# RC4089: Unparsed Raw Web Content Delivery

- **Rule:** `RC4089`
- **Slug:** `raw-content-in-www`
- **CWE:** CWE-433
- **Severity:** warning
- **Precision:** medium
- **Languages:** repo

## What it reports

Raw content delivered unparsed: files with code/data/secret extensions
(.R/.Rmd/.rds/.RData/.rda/.sqlite/.db/.env/.Renviron/.inc/.bak/.old/.orig/.php~/.swp/.sql/.py/.config)
under a Shiny app's www/, inst/www, addResourcePath()/plumber
pr_static() directories, or the web document root (htdocs, public,
public_html, wwwroot, static); Apache/nginx configs lacking deny rules
for those extensions Checked here: repo.

## Reported

```
helper <- function() 1
```

## Suppress it

Put `rkanary: ignore RC4089` in a comment on the line, or on the line above.

