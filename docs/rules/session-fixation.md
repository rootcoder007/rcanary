# RC6409: Session Fixation

- **Rule:** `RC6409`
- **Slug:** `session-fixation`
- **CWE:** CWE-384
- **Severity:** error
- **Precision:** medium
- **Languages:** php, java, javascript, typescript

## What it reports

Login without session-id rotation: in functions/routes named
login|signin|authenticate that store the user in the session
(session.setAttribute("user"), $_SESSION['user']=, req.session.user=,
session['user_id']=, session$userData$user <-), no call to
request.changeSessionId()/session.invalidate()+getSession(true),
session_regenerate_id(true), req.session.regenerate(), reset_session,
flask session.clear() before set; Spring
sessionManagement().sessionFixation().none() Checked here: php, java,
javascript, typescript.

## Reported

```
$_SESSION['uid'] = $row['id'];
```

## Not reported

```
session_regenerate_id(true); $_SESSION['uid'] = $row['id'];
```

## Suppress it

Put `rcanary: ignore RC6409` in a comment on the line, or on the line above.

