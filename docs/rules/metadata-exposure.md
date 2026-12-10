# RC7710: Exposure of Sensitive Information Through Metadata

- **Rule:** `RC7710`
- **Slug:** `metadata-exposure`
- **CWE:** CWE-1230
- **Severity:** warning
- **Precision:** medium
- **Languages:** r, python, nginx

## What it reports

nginx `autoindex on`, Apache `Options +Indexes`, .htaccess without
-Indexes; request handlers (plumber/Flask/express) returning
file.info()/os.stat() size/mtime/existence for request-derived paths
before an authorization check; uploaded images served without EXIF
stripping Checked here: r, python, nginx.

## Reported

```
#* @get /stat
function(req) file.info(req$args$path)
```

## Not reported

```
#* @get /stat
function(req) list(ok = TRUE)
```

## Suppress it

Put `rcanary: ignore RC7710` in a comment on the line, or on the line above.

