# RC1014: Request data is rendered as HTML

- **Rule:** `RC1014`
- **Slug:** `shiny-xss`
- **CWE:** CWE-79, CWE-80, CWE-81, CWE-85, CWE-86, CWE-87
- **Severity:** error
- **Precision:** medium
- **Languages:** r, python, javascript, typescript, java, php

## What it reports

shiny::HTML() or htmltools::HTML() renders data from a request without
escaping, which is cross-site scripting.

## Reported

```
server <- function(input, output) output$x <- renderUI(HTML(input$name))
```

## Not reported

```
server <- function(input, output) output$x <- renderUI(htmltools::htmlEscape(input$name))
```

## Suppress it

Put `rcanary: ignore RC1014` in a comment on the line, or on the line above.

