# RC4097: Non-exit on Failed Initialization

- **Rule:** `RC4097`
- **Slug:** `init-failure-ignored`
- **CWE:** CWE-455
- **Severity:** warning
- **Precision:** medium
- **Languages:** go, r, python

## What it reports

Initialisation failure ignored: swallowed-error/error-not-reported
(CWE-390/392) patterns located inside init code: R .onLoad/.onAttach,
Python module top level/__init__/setup/load_config, Go init()/main()
config load with err ignored (_ = err, or `cfg, _ :=`), C main()/init
functions ignoring the return of config parse/open/SSL_CTX_* setup,
Java static initialisers/@PostConstruct with empty catch Checked here:
go, r, python.

## Reported

```
cfg, _ := LoadConfig(path)
```

## Not reported

```
cfg, err := LoadConfig(path); if err != nil { log.Fatal(err) }
```

## Suppress it

Put `rcanary: ignore RC4097` in a comment on the line, or on the line above.

