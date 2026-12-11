# RC7019: Unprotected Primary Channel

- **Rule:** `RC7019`
- **Slug:** `unprotected-admin-channel`
- **CWE:** CWE-419
- **Severity:** error
- **Precision:** high
- **Languages:** bash, dockerfile, yaml, python, properties, text, ini

## What it reports

Administrative channel without protection: Spring
management.endpoints.web.exposure.include=* with no security on
actuator; Jupyter c.NotebookApp/ServerApp.token = '' and password = ''
or --NotebookApp.token=''; Redis protected-mode no / no requirepass
with bind 0.0.0.0; Docker daemon -H tcp://0.0.0.0:2375 without
--tlsverify; Flask/plumber/httpuv/shiny admin or debug routes (/admin,
/debug, /shutdown) served on host 0.0.0.0 with no auth filter;
Werkzeug debug=True on 0.0.0.0 Checked here: bash, dockerfile, yaml,
python, properties, text, ini.

## Reported

```
jupyter lab --ip=0.0.0.0 --NotebookApp.token=''
```

## Not reported

```
jupyter lab --ip=127.0.0.1
```

## Suppress it

Put `rkanary: ignore RC7019` in a comment on the line, or on the line above.

