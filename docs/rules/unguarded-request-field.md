# RC4054: Improper Handling of Values

- **Rule:** `RC4054`
- **Slug:** `unguarded-request-field`
- **CWE:** CWE-229
- **Severity:** note
- **Precision:** low
- **Languages:** r, python, javascript, typescript

## What it reports

Request field (shiny input$x, plumber req$args$x/endpoint argument
without default, Python request.args["x"]/request.json["x"], JS
req.query.x/req.body.x) used in a condition, arithmetic or sink with
no
is.null()/missing()/shiny::req()/validate(need())/.get(default)/undefined
check on any path Checked here: r, python, javascript, typescript.

## Reported

```
output$p <- renderPlot(hist(data[[input$col]]))
```

## Not reported

```
output$p <- renderPlot({ req(input$col); hist(data[[input$col]]) })
```

## Precision

This rule is a heuristic: it matches a pattern in one file (or names across files) and cannot see types, data flow or intent, so it will report some correct code and miss some defects. Treat a finding as a prompt for review.

## Suppress it

Put `rkanary: ignore RC4054` in a comment on the line, or on the line above.

