# RC6822: Improper Control of Filename for Include/Require Statement in PHP Program

- **Rule:** `RC6822`
- **Slug:** `php-include-injection`
- **CWE:** CWE-98
- **Severity:** error
- **Precision:** high
- **Languages:** php, ini

## What it reports

Taint: $_GET/$_POST/$_REQUEST/$_COOKIE/$_SERVER/$_FILES ->
include/include_once/require/require_once argument (any non-literal
path built from them, incl. concatenation). Also php.ini
allow_url_include=On. Checked here: php, ini.

## Reported

```
include($_GET["page"] . ".php");
```

## Not reported

```
include(__DIR__ . "/pages/" . basename($page) . ".php");
```

## Suppress it

Put `rcanary: ignore RC6822` in a comment on the line, or on the line above.

