# RC7006: Improper Neutralization of Server-Side Includes (SSI) Within a Web Page

- **Rule:** `RC7006`
- **Slug:** `ssi-enabled`
- **CWE:** CWE-97
- **Severity:** warning
- **Precision:** medium
- **Languages:** nginx, apache

## What it reports

Apache config/.htaccess 'Options +Includes' or 'AddOutputFilter
INCLUDES', nginx 'ssi on;'; plus R/other code writing request data
into .shtml files or into output served through an SSI-enabled
location Checked here: nginx, apache.

## Reported

```
location / { ssi on; }
```

## Not reported

```
location / { ssi off; }
```

## Suppress it

Put `rkanary: ignore RC7006` in a comment on the line, or on the line above.

