# RC4222: Data Resource Access without Use of Connection Pooling

- **Rule:** `RC4222`
- **Slug:** `no-connection-pool`
- **CWE:** CWE-1072
- **Severity:** note
- **Precision:** medium
- **Languages:** r, java

## What it reports

R: DBI::dbConnect inside shiny server function, plumber endpoint or
function called per request with no pool::dbPool in package; Java:
DriverManager.getConnection in servlet/service code; Python:
psycopg2.connect inside request handler Checked here: r, java.

## Reported

```
server <- function(input, output) { con <- DBI::dbConnect(RPostgres::Postgres()) }
```

## Not reported

```
pool <- pool::dbPool(RPostgres::Postgres())
server <- function(input, output) { x <- DBI::dbGetQuery(pool, "SELECT 1") }
```

## Suppress it

Put `rcanary: ignore RC4222` in a comment on the line, or on the line above.

