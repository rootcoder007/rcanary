# RC4108: Exposure of Data Element to Wrong Session

- **Rule:** `RC4108`
- **Slug:** `cross-session-state`
- **CWE:** CWE-488
- **Severity:** warning
- **Precision:** medium
- **Languages:** r

## What it reports

Shiny: <<- or assign(envir=globalenv()) inside the server function, or
reactiveValues()/mutable env created at file top level and written
from server. Flask/Django/Express: module-level dict/list mutated
inside a request handler. Java servlet: instance field written in
doGet/doPost. Checked here: r.

## Reported

```
server <- function(input, output, session) { current_user <<- input$user }
```

## Not reported

```
server <- function(input, output, session) { session$userData$user <- input$user }
```

## Suppress it

Put `rkanary: ignore RC4108` in a comment on the line, or on the line above.

