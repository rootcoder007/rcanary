# RC7021: Deployment of Wrong Handler

- **Rule:** `RC7021`
- **Slug:** `wrong-handler-mapping`
- **CWE:** CWE-430
- **Severity:** error
- **Precision:** high
- **Languages:** apache, nginx

## What it reports

Wrong handler mapping: Apache AddHandler/AddType/SetHandler mapping
php-script/cgi-script to non-script extensions (.jpg, .png, .txt,
.gif) or to the uploads directory; nginx `location ~ \.php` passing to
fastcgi without try_files $uri =404 with cgi.fix_pathinfo=1 in
php.ini; web.xml url-pattern mapping a servlet to /* that should be
static; IIS handlers with path="*" verb="*" to a script processor
Checked here: apache, nginx.

## Reported

```
AddType application/x-httpd-php .jpg
```

## Not reported

```
AddType image/jpeg .jpg
```

## Suppress it

Put `rcanary: ignore RC7021` in a comment on the line, or on the line above.

