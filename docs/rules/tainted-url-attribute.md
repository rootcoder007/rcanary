# RC4005: Improper Neutralization of Script in Attributes of IMG Tags in a Web Page

- **Rule:** `RC4005`
- **Slug:** `tainted-url-attribute`
- **CWE:** CWE-82, CWE-83, CWE-84
- **Severity:** warning
- **Precision:** medium
- **Languages:** r

## What it reports

request data -> URL/event attributes of htmltools tags (tags$a(href=),
tags$img(src=), tags$iframe(src=), any on* = attribute,
shiny::a(href=)) without a scheme allowlist (grepl('^https?://') guard
or httr::parse_url scheme check); htmltools escapes quotes but not
javascript:/data: schemes Checked here: r.

## Reported

```
tags$a(href = input$link, 'open')
```

## Not reported

```
tags$a(href = if (grepl("^https://", input$link)) input$link else "#", 'open')
```

## Suppress it

Put `rcanary: ignore RC4005` in a comment on the line, or on the line above.

