# RC7001: J2EE Misconfiguration: Data Transmission Without Encryption

- **Rule:** `RC7001`
- **Slug:** `j2ee-no-transport-guarantee`
- **CWE:** CWE-5
- **Severity:** warning
- **Precision:** high
- **Languages:** xml

## What it reports

WEB-INF/web.xml: a <security-constraint> whose <user-data-constraint>
is missing or has <transport-guarantee> NONE (not
CONFIDENTIAL/INTEGRAL) Checked here: xml.

## Reported

```
<web-app><security-constraint><user-data-constraint><transport-guarantee>NONE</transport-guarantee></user-data-constraint></security-constraint></web-app>
```

## Not reported

```
<web-app><security-constraint><user-data-constraint><transport-guarantee>CONFIDENTIAL</transport-guarantee></user-data-constraint></security-constraint></web-app>
```

## Suppress it

Put `rcanary: ignore RC7001` in a comment on the line, or on the line above.

