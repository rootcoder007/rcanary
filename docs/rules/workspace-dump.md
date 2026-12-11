# RC4049: Improper Removal of Sensitive Information Before Storage or Transfer

- **Rule:** `RC4049`
- **Slug:** `workspace-dump`
- **CWE:** CWE-212
- **Severity:** warning
- **Precision:** medium
- **Languages:** r, python, repo

## What it reports

save.image()/save(list = ls())/saveRDS(environment()) or Python
pickle.dump(locals()/globals()) persisting the whole workspace
(secrets included); repository tracks .RData, .Rhistory, .env, *.pem,
id_rsa, credentials.json, *.sqlite with personal data; data frames
with columns named ssn|sin|password|dob|email written to shared
outputs without dropping them Checked here: r, python, repo.

## Reported

```
save.image("session.RData")
```

## Not reported

```
saveRDS(model, "model.rds")
```

## Suppress it

Put `rkanary: ignore RC4049` in a comment on the line, or on the line above.

