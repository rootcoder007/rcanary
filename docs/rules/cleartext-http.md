# RC4613: Cleartext Transmission of Sensitive Information

- **Rule:** `RC4613`
- **Slug:** `cleartext-http`
- **CWE:** CWE-319
- **Severity:** warning
- **Precision:** high
- **Languages:** r, c, cpp

## What it reports

R: string literal starting with http:// (host not
localhost/127.0.0.1/::1) used as URL arg of httr::GET/POST/VERB,
httr2::request, curl::curl/curl_fetch_*, download.file, url(),
jsonlite::fromJSON(url), or as the default of Sys.getenv("*URL*",
unset=). Raise to error when the same call carries
authenticate()/add_headers(Authorization|api-key)/a secret-named
variable. C: curl_easy_setopt(h, CURLOPT_URL, "http://..."). Checked
here: r, c, cpp.

## Reported

```
httr::POST("http://api.example.org/v1", httr::add_headers(Authorization = key))
```

## Not reported

```
httr::POST("https://api.example.org/v1", httr::add_headers(Authorization = key))
```

## Suppress it

Put `rcanary: ignore RC4613` in a comment on the line, or on the line above.

