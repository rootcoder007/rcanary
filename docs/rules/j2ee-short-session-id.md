# RC7002: J2EE Misconfiguration: Insufficient Session-ID Length

- **Rule:** `RC7002`
- **Slug:** `j2ee-short-session-id`
- **CWE:** CWE-6
- **Severity:** warning
- **Precision:** high
- **Languages:** xml

## What it reports

weblogic.xml <session-descriptor><id-length> (or session-param
IDLength) below 32; Tomcat context.xml <Manager sessionIdLength> below
16 bytes Checked here: xml.

## Reported

```
<Context><Manager sessionIdLength="8"/></Context>
```

## Not reported

```
<Context><Manager sessionIdLength="32"/></Context>
```

## Suppress it

Put `rkanary: ignore RC7002` in a comment on the line, or on the line above.

