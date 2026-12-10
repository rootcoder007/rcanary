# RC4039: Incomplete List of Disallowed Inputs

- **Rule:** `RC4039`
- **Slug:** `denylist-filter`
- **CWE:** CWE-184
- **Severity:** warning
- **Precision:** medium
- **Languages:** r, python

## What it reports

A denylist filter used as the only neutralisation before a
command/HTML/SQL/path sink: gsub/re.sub/replace with a character class
or literal list of bad tokens ([;&|`$], <script>, DROP, ..) or an
extension denylist %in%/in; reported alongside RC1001/RC1003/RC1014
because gsub propagates taint Checked here: r, python.

## Reported

```
system(paste("ping", gsub("[;&|]", "", input$host)))
```

## Not reported

```
system2("ping", shQuote(input$host))
```

## Suppress it

Put `rcanary: ignore RC4039` in a comment on the line, or on the line above.

