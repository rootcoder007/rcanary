# RC4210: Use of Redundant Code

- **Rule:** `RC4210`
- **Slug:** `duplicate-code`
- **CWE:** CWE-1041
- **Severity:** note
- **Precision:** low
- **Languages:** r, c, cpp, python, javascript, typescript, java

## What it reports

token-level clone detection: identical/near-identical function bodies
or blocks >= 10 lines appearing in more than one place Checked here:
r, c, cpp, python, javascript, typescript, java.

## Reported

```
f <- function(x) {
  y <- x + 1; z <- y * 2; w <- z - 3; v <- w / 4; u <- v ^ 2; t <- sqrt(u); s <- t + 7; r <- s * 8; q <- r - 9; p <- q / 10; o <- p + 11; n <- o * 12; m <- n - 13; l <- m / 14; k <- l + 15; j <- k * 16; m + j
}
g <- function(x) {
  y <- x + 1; z <- y * 2; w <- z - 3; v <- w / 4; u <- v ^ 2; t <- sqrt(u); s <- t + 7; r <- s * 8; q <- r - 9; p <- q / 10; o <- p + 11; n <- o * 12; m <- n - 13; l <- m / 14; k <- l + 15; j <- k * 16; m + j
}
```

## Not reported

```
f <- function(x) {
  y <- x + 1; z <- y * 2; w <- z - 3; v <- w / 4; u <- v ^ 2; t <- sqrt(u); s <- t + 7; r <- s * 8; q <- r - 9; p <- q / 10; o <- p + 11; n <- o * 12; m <- n - 13; l <- m / 14; k <- l + 15; j <- k * 16; m + j
}
g <- function(x) f(x)
```

## Precision

This rule is a heuristic: it matches a pattern in one file (or names across files) and cannot see types, data flow or intent, so it will report some correct code and miss some defects. Treat a finding as a prompt for review.

## Suppress it

Put `rkanary: ignore RC4210` in a comment on the line, or on the line above.

