# RC7028: Exposure of Access Control List Files to an Unauthorized Control Sphere

- **Rule:** `RC7028`
- **Slug:** `acl-file-exposed`
- **CWE:** CWE-529
- **Severity:** warning
- **Precision:** medium
- **Languages:** repo

## What it reports

ACL/credential files (.htaccess, .htpasswd, web.config, *.acl,
authorized_keys, shinyproxy application.yml with users) inside
web-served directories (www/, public/, static/, inst/www/); nginx
without location ~ /\.ht { deny all; }. Checked here: repo.

## Reported

```
admin:$apr1$abc$def
```

## Suppress it

Put `rkanary: ignore RC7028` in a comment on the line, or on the line above.

