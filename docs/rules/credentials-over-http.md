# RC4123: Unprotected Transport of Credentials

- **Rule:** `RC4123`
- **Slug:** `credentials-over-http`
- **CWE:** CWE-523
- **Severity:** error
- **Precision:** high
- **Languages:** r, python, javascript, typescript, html

## What it reports

Request to a literal or derived http:// URL (not https) that carries
credentials: httr
authenticate()/add_headers(Authorization|X-Api-Key|token)/query with
secret names, curl handle_setopt(userpwd|httpauth), httr2
req_auth_*/req_headers(Authorization), DBI connect with password over
non-TLS; HTML <form> with password input posting to http://. Checked
here: r, python, javascript, typescript, html.

## Reported

```
httr::GET("http://api.example.org/v1", httr::add_headers(Authorization = paste("Bearer", key)))
```

## Not reported

```
httr::GET("https://api.example.org/v1", httr::add_headers(Authorization = paste("Bearer", key)))
```

## Suppress it

Put `rcanary: ignore RC4123` in a comment on the line, or on the line above.

