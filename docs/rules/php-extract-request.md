# RC6823: PHP External Variable Modification

- **Rule:** `RC6823`
- **Slug:** `php-extract-request`
- **CWE:** CWE-473
- **Severity:** error
- **Precision:** high
- **Languages:** php, ini

## What it reports

PHP calls extract($_GET|$_POST|$_REQUEST|$_COOKIE) without
EXTR_SKIP/EXTR_PREFIX_*, parse_str() with one argument,
import_request_variables(); php.ini register_globals=On. Checked here:
php, ini.

## Reported

```
extract($_POST);
```

## Not reported

```
$name = $_POST['name'] ?? '';
```

## Suppress it

Put `rcanary: ignore RC6823` in a comment on the line, or on the line above.

