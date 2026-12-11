# RC7030: Exposure of Information Through Directory Listing

- **Rule:** `RC7030`
- **Slug:** `directory-listing-enabled`
- **CWE:** CWE-548
- **Severity:** warning
- **Precision:** high
- **Languages:** nginx, apache, javascript, typescript, python, r

## What it reports

nginx autoindex on; Apache Options Indexes without -Indexes; .htaccess
Options +Indexes; Express serve-index(); Python http.server /
SimpleHTTPRequestHandler in app code; R servr::httd()/httpuv
staticPath over project or home dirs in deployed code. Checked here:
nginx, apache, javascript, typescript, python, r.

## Reported

```
location /files { autoindex on; }
```

## Not reported

```
location /files { autoindex off; }
```

## Suppress it

Put `rkanary: ignore RC7030` in a comment on the line, or on the line above.

