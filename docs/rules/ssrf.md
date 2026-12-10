# RC1015: Request data controls an outbound URL

- **Rule:** `RC1015`
- **Slug:** `ssrf`
- **CWE:** CWE-918
- **Severity:** error
- **Precision:** medium
- **Languages:** r, python, javascript, typescript, java, php, go

## What it reports

The URL passed to httr or curl comes from request data, so the server
can be made to reach internal addresses.

## Reported

```
server <- function(input, output) httr::GET(input$url)
```

## Not reported

```
server <- function(input, output) httr::GET("https://api.example.org")
```

## Suppress it

Put `rcanary: ignore RC1015` in a comment on the line, or on the line above.

