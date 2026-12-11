# RC7003: J2EE Misconfiguration: Missing Custom Error Page

- **Rule:** `RC7003`
- **Slug:** `j2ee-missing-error-page`
- **CWE:** CWE-7
- **Severity:** warning
- **Precision:** high
- **Languages:** xml

## What it reports

WEB-INF/web.xml has no <error-page> with
<exception-type>java.lang.Throwable</exception-type> or
<error-code>500</error-code> Checked here: xml.

## Reported

```
<web-app><servlet><servlet-name>a</servlet-name></servlet></web-app>
```

## Not reported

```
<web-app><error-page><exception-type>java.lang.Throwable</exception-type><location>/error</location></error-page></web-app>
```

## Suppress it

Put `rkanary: ignore RC7003` in a comment on the line, or on the line above.

