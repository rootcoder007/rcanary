# RC6032: Insufficient Session Timeout Value

- **Rule:** `RC6032`
- **Slug:** `session-timeout-missing`
- **CWE:** CWE-1463
- **Severity:** warning
- **Precision:** medium
- **Languages:** xml, javascript, typescript, python, ini

## What it reports

Session config without or with excessive timeout: express-session
without cookie.maxAge; Django SESSION_COOKIE_AGE > 1 day; PHP
session.gc_maxlifetime/cookie_lifetime 0 or huge; web.xml
<session-timeout> -1 or > 60; R plumber/shiny session cookies with no
expiration. Checked here: xml, javascript, typescript, python, ini.

## Reported

```
<session-config><session-timeout>-1</session-timeout></session-config>
```

## Not reported

```
<session-config><session-timeout>30</session-timeout></session-config>
```

## Suppress it

Put `rkanary: ignore RC6032` in a comment on the line, or on the line above.

