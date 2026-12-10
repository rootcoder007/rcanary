# RC6824: Incomplete Identification of Uploaded File Variables (PHP)

- **Rule:** `RC6824`
- **Slug:** `php-upload-unverified`
- **CWE:** CWE-616
- **Severity:** warning
- **Precision:** medium
- **Languages:** php

## What it reports

Use of $HTTP_POST_FILES or $_FILES[..]['tmp_name'] passed to
copy()/rename()/fopen() without
is_uploaded_file()/move_uploaded_file(); $_FILES[..]['name'] used as
destination path. Checked here: php.

## Reported

```
copy($_FILES["f"]["tmp_name"], "up/" . $_FILES["f"]["name"]);
```

## Not reported

```
move_uploaded_file($_FILES["f"]["tmp_name"], "up/" . bin2hex(random_bytes(8)));
```

## Suppress it

Put `rcanary: ignore RC6824` in a comment on the line, or on the line above.

