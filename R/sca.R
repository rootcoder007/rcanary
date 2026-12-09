# SPDX-License-Identifier: LicenseRef-Proprietary

# Internal constructors -------------------------------------------------

rc_empty_deps <- function() {
  data.frame(
    package = character(),
    version = character(),
    source = character(),
    stringsAsFactors = FALSE
  )
}

rc_empty_findings <- function() {
  data.frame(
    package = character(),
    version = character(),
    id = character(),
    summary = character(),
    severity = character(),
    fixed = character(),
    stringsAsFactors = FALSE
  )
}

rc_first_chr <- function(x) {
  if (is.null(x) || !length(x) || is.na(x[[1L]])) {
    return(NA_character_)
  }
  as.character(x[[1L]])
}

rc_description_path <- function(path) {
  if (dir.exists(path)) {
    return(file.path(path, "DESCRIPTION"))
  }
  path
}

rc_project_dir <- function(path) {
  if (dir.exists(path)) path else dirname(path)
}

# Dependency parsing ----------------------------------------------------

rc_parse_dep_entry <- function(entry) {
  entry <- trimws(entry)
  if (!nzchar(entry)) {
    return(NULL)
  }
  name <- trimws(sub("\\(.*$", "", entry))
  if (!nzchar(name) || identical(name, "R")) {
    return(NULL)
  }
  version <- NA_character_
  inside <- sub("^[^(]*\\(([^)]*)\\).*$", "\\1", entry)
  if (!identical(inside, entry)) {
    version <- trimws(sub("^[^0-9]*", "", inside))
    if (!nzchar(version)) {
      version <- NA_character_
    }
  }
  list(package = name, version = version)
}

# Reads Depends, Imports, Suggests and LinkingTo and returns one row per
# dependency. Version constraints such as "(>= 1.2.0)" are reduced to the
# version number they mention, which is the shape the OSV API expects.
# The "R" pseudo-package is skipped, and a missing file yields no rows.
rc_parse_deps <- function(path) {
  stopifnot(is.character(path), length(path) == 1L, !is.na(path))
  file <- rc_description_path(path)
  if (!file.exists(file)) {
    return(rc_empty_deps())
  }
  fields <- tryCatch(read.dcf(file), error = function(e) NULL)
  if (is.null(fields) || !nrow(fields)) {
    return(rc_empty_deps())
  }
  rows <- list()
  for (field in c("Depends", "Imports", "Suggests", "LinkingTo")) {
    if (!field %in% colnames(fields)) {
      next
    }
    value <- fields[1L, field]
    if (is.na(value) || !nzchar(trimws(value))) {
      next
    }
    for (entry in strsplit(value, ",", fixed = TRUE)[[1L]]) {
      parsed <- rc_parse_dep_entry(entry)
      if (is.null(parsed)) {
        next
      }
      rows[[length(rows) + 1L]] <- data.frame(
        package = parsed$package,
        version = parsed$version,
        source = field,
        stringsAsFactors = FALSE
      )
    }
  }
  if (!length(rows)) {
    return(rc_empty_deps())
  }
  deps <- do.call(rbind, rows)
  rownames(deps) <- NULL
  deps
}

# Reads the R packages pinned in an renv.lock beside the package. Returns
# the same package/version/source shape as rc_parse_deps(), sorted by name,
# and no rows when the lock file or jsonlite is absent.
rc_read_renv <- function(path) {
  stopifnot(is.character(path), length(path) == 1L, !is.na(path))
  file <- file.path(rc_project_dir(path), "renv.lock")
  if (!file.exists(file)) {
    return(rc_empty_deps())
  }
  if (!requireNamespace("jsonlite", quietly = TRUE)) {
    return(rc_empty_deps())
  }
  lock <- tryCatch(
    jsonlite::fromJSON(file, simplifyVector = FALSE),
    error = function(e) NULL
  )
  if (is.null(lock) || is.null(lock$Packages) || !length(lock$Packages)) {
    return(rc_empty_deps())
  }
  packages <- lock$Packages
  labels <- names(packages)
  rows <- lapply(seq_along(packages), function(i) {
    entry <- packages[[i]]
    name <- rc_first_chr(entry$Package)
    if (is.na(name)) {
      name <- labels[[i]]
    }
    version <- rc_first_chr(entry$Version)
    data.frame(
      package = name,
      version = version,
      source = "renv",
      stringsAsFactors = FALSE
    )
  })
  deps <- do.call(rbind, rows)
  rownames(deps) <- NULL
  deps <- deps[order(deps$package), , drop = FALSE]
  rownames(deps) <- NULL
  deps
}

# Python lockfiles ------------------------------------------------------

# requirements.txt is read strictly: only "name==version" lines are pinned
# enough for a version query. Ranges are skipped because a range is not a
# release, and querying a range as a version returns the wrong advisories.
rc_parse_requirements <- function(path) {
  file <- file.path(rc_project_dir(path), "requirements.txt")
  empty <- rc_empty_deps()
  if (!file.exists(file)) {
    return(empty)
  }
  lines <- readLines(file, warn = FALSE, encoding = "UTF-8")
  lines <- trimws(sub("#.*$", "", lines))
  lines <- lines[nzchar(lines) & !startsWith(lines, "-")]
  hit <- grepl("^[A-Za-z0-9_.-]+==", lines)
  lines <- lines[hit]
  if (!length(lines)) {
    return(empty)
  }
  parts <- strsplit(lines, "==", fixed = TRUE)
  data.frame(
    package = vapply(parts, `[[`, character(1), 1L),
    version = vapply(parts, `[[`, character(1), 2L),
    source = "requirements",
    stringsAsFactors = FALSE
  )
}

# Poetry and uv lock files share the [[package]] block shape. Only the two
# scalar fields are read; TOML nesting is irrelevant for a package/version
# lookup. Ceiling: a name or version split across lines is missed.
rc_parse_toml_lock <- function(file, source) {
  empty <- rc_empty_deps()
  if (!file.exists(file)) {
    return(empty)
  }
  lines <- readLines(file, warn = FALSE, encoding = "UTF-8")
  starts <- grep("^\\[\\[package\\]\\]", lines)
  if (!length(starts)) {
    return(empty)
  }
  ends <- c(starts[-1L] - 1L, length(lines))
  rows <- lapply(seq_along(starts), function(i) {
    block <- lines[starts[[i]]:ends[[i]]]
    name_line <- grep("^name[[:space:]]*=", block, value = TRUE)
    version_line <- grep("^version[[:space:]]*=", block, value = TRUE)
    if (!length(name_line) || !length(version_line)) {
      return(NULL)
    }
    name <- sub("^name[[:space:]]*=[[:space:]]*\"([^\"]+)\".*$", "\\1", name_line[[1L]])
    version <- sub("^version[[:space:]]*=[[:space:]]*\"([^\"]+)\".*$", "\\1", version_line[[1L]])
    data.frame(package = name, version = version, source = source,
               stringsAsFactors = FALSE)
  })
  rows <- Filter(Negate(is.null), rows)
  if (!length(rows)) {
    return(empty)
  }
  out <- do.call(rbind, rows)
  rownames(out) <- NULL
  out
}

# Pipfile.lock is JSON: default and develop maps, each entry with
# version = "==1.2.3".
rc_parse_pipfile <- function(path) {
  file <- file.path(rc_project_dir(path), "Pipfile.lock")
  empty <- rc_empty_deps()
  if (!file.exists(file) || !requireNamespace("jsonlite", quietly = TRUE)) {
    return(empty)
  }
  lock <- tryCatch(jsonlite::fromJSON(file, simplifyVector = FALSE),
                   error = function(e) NULL)
  if (is.null(lock)) {
    return(empty)
  }
  rows <- list()
  for (section in c("default", "develop")) {
    entries <- lock[[section]]
    if (is.null(entries) || !length(entries)) {
      next
    }
    for (name in names(entries)) {
      version <- rc_first_chr(entries[[name]]$version)
      version <- sub("^==", "", version)
      if (!is.na(version) && nzchar(version)) {
        rows[[length(rows) + 1L]] <- data.frame(
          package = name, version = version, source = "Pipfile.lock",
          stringsAsFactors = FALSE
        )
      }
    }
  }
  if (!length(rows)) {
    return(empty)
  }
  out <- do.call(rbind, rows)
  rownames(out) <- NULL
  out
}

# OSV -------------------------------------------------------------------

rc_osv_url <- function() {
  "https://api.osv.dev/v1"
}

# One request through the curl binary. Returns the parsed JSON body, or
# NULL for any transport, HTTP or parsing problem, so callers can degrade
# to an empty result instead of failing. Arguments that carry spaces are
# shell-quoted because system2() hands its command line to a shell.
rc_osv_request <- function(url, payload = NULL) {
  curl <- Sys.which("curl")
  if (!nzchar(curl)) {
    return(NULL)
  }
  answer <- tempfile("rcanary-osv-", fileext = ".json")
  on.exit(unlink(answer), add = TRUE)
  args <- c(
    "-sS", "--max-time", "20", "--connect-timeout", "10",
    "-o", shQuote(answer), "-w", "%{http_code}",
    "-H", shQuote("Accept: application/json")
  )
  if (!is.null(payload)) {
    body <- tempfile("rcanary-osv-", fileext = ".json")
    on.exit(unlink(body), add = TRUE)
    writeLines(as.character(payload), body, useBytes = TRUE)
    args <- c(
      args, "-X", "POST",
      "-H", shQuote("Content-Type: application/json"),
      "--data-binary", paste0("@", shQuote(body))
    )
  }
  status <- suppressWarnings(system2(
    curl, c(args, shQuote(url)), stdout = TRUE, stderr = FALSE
  ))
  if (!identical(trimws(paste(status, collapse = "")), "200")) {
    return(NULL)
  }
  if (!file.exists(answer)) {
    return(NULL)
  }
  lines <- tryCatch(readLines(answer, warn = FALSE), error = function(e) NULL)
  if (is.null(lines) || !length(lines)) {
    return(NULL)
  }
  tryCatch(
    jsonlite::fromJSON(paste(lines, collapse = "\n"), simplifyVector = FALSE),
    error = function(e) NULL
  )
}

rc_osv_severity <- function(vuln) {
  label <- NULL
  if (!is.null(vuln$database_specific)) {
    label <- vuln$database_specific$severity
  }
  if (is.null(label) && length(vuln$severity)) {
    first <- vuln$severity[[1L]]
    label <- first$score
    if (is.null(label)) {
      label <- first$type
    }
  }
  rc_first_chr(label)
}

rc_osv_fixed <- function(vuln, package) {
  fixed <- character()
  for (affected in vuln$affected) {
    name <- rc_first_chr(affected$package$name)
    if (!is.na(name) && !identical(name, package)) {
      next
    }
    for (range in affected$ranges) {
      for (event in range$events) {
        version <- rc_first_chr(event$fixed)
        if (!is.na(version)) {
          fixed <- c(fixed, version)
        }
      }
    }
  }
  fixed <- unique(fixed[nzchar(fixed)])
  if (!length(fixed)) {
    return(NA_character_)
  }
  paste(fixed, collapse = ", ")
}

# The batch endpoint only returns identifiers, so each advisory is fetched
# once to fill in its summary, severity and fix. Failures leave those
# fields empty rather than dropping the finding.
rc_osv_detail <- function(ids) {
  details <- list()
  for (id in ids) {
    details[[id]] <- rc_osv_request(paste0(
      rc_osv_url(), "/vulns/", utils::URLencode(id, reserved = TRUE)
    ))
  }
  details
}

# Sends one batch request to https://api.osv.dev/v1/querybatch. Network and
# parsing problems are never fatal: every failure path returns the empty,
# correctly typed findings frame so a scan can carry on offline.
rc_osv_query <- function(pkgs) {
  empty <- rc_empty_findings()
  if (!is.data.frame(pkgs) || !nrow(pkgs)) {
    return(empty)
  }
  if (!all(c("package", "version") %in% names(pkgs))) {
    return(empty)
  }
  if (!requireNamespace("jsonlite", quietly = TRUE)) {
    return(empty)
  }

  ecosystem <- if ("ecosystem" %in% names(pkgs)) pkgs$ecosystem else rep("CRAN", nrow(pkgs))
  queries <- lapply(seq_len(nrow(pkgs)), function(i) {
    query <- list(package = list(
      ecosystem = as.character(ecosystem[[i]]),
      name = as.character(pkgs$package[[i]])
    ))
    version <- pkgs$version[[i]]
    if (!is.na(version) && nzchar(version)) {
      query$version <- as.character(version)
    }
    query
  })
  body <- jsonlite::toJSON(list(queries = queries), auto_unbox = TRUE, null = "null")
  parsed <- rc_osv_request(paste0(rc_osv_url(), "/querybatch"), body)
  if (is.null(parsed) || is.null(parsed$results)) {
    return(empty)
  }

  matches <- list()
  ids <- character()
  results <- parsed$results
  for (i in seq_along(results)) {
    if (i > nrow(pkgs)) {
      break
    }
    vulns <- results[[i]]$vulns
    if (is.null(vulns) || !length(vulns)) {
      next
    }
    for (vuln in vulns) {
      id <- rc_first_chr(vuln$id)
      if (is.na(id)) {
        next
      }
      matches[[length(matches) + 1L]] <- list(
        row = i,
        vuln = vuln,
        id = id,
        package = as.character(pkgs$package[[i]])
      )
      ids <- c(ids, id)
    }
  }
  if (!length(matches)) {
    return(empty)
  }

  details <- rc_osv_detail(unique(ids))
  rows <- lapply(matches, function(match) {
    detail <- details[[match$id]]
    if (is.null(detail)) {
      detail <- match$vuln
    }
    data.frame(
      package = match$package,
      version = as.character(pkgs$version[[match$row]]),
      id = match$id,
      summary = rc_first_chr(detail$summary),
      severity = rc_osv_severity(detail),
      fixed = rc_osv_fixed(detail, match$package),
      stringsAsFactors = FALSE
    )
  })
  findings <- do.call(rbind, rows)
  rownames(findings) <- NULL
  findings
}

# Public entry point ----------------------------------------------------

#' Check declared dependencies for known vulnerabilities
#'
#' An opt-in software-composition check. It combines the dependencies declared
#' in `DESCRIPTION` and the versions pinned in `renv.lock` with Python pins
#' from `requirements.txt`, `poetry.lock`, `uv.lock` and `Pipfile.lock`, then
#' asks the OSV database (<https://osv.dev>) for published vulnerabilities
#' affecting those CRAN and PyPI packages. It needs network access, the suggested `jsonlite`
#' package and the system `curl` binary; without them it returns no rows
#' instead of failing.
#'
#' A locked version wins over a declared constraint, and a package declared
#' without a version is looked up as a whole rather than at one release.
#'
#' @param path A package directory or the path to a `DESCRIPTION` file.
#' @return A data.frame with columns `package`, `version`, `id` (the OSV
#'   identifier), `summary`, `severity` and `fixed` (the versions that
#'   repair the issue, or `NA`). Zero rows when nothing is found.
#' @examples
#' # A directory without DESCRIPTION or renv.lock has nothing to check,
#' # and no request is made.
#' findings <- rcanary_sca(tempdir())
#' nrow(findings)
#' @export
rcanary_sca <- function(path = ".") {
  stopifnot(is.character(path), length(path) == 1L, !is.na(path))
  project <- rc_project_dir(path)
  cran <- rbind(rc_parse_deps(path), rc_read_renv(path))
  cran$ecosystem <- rep("CRAN", nrow(cran))
  python <- rbind(
    rc_parse_requirements(path),
    rc_parse_toml_lock(file.path(project, "poetry.lock"), "poetry.lock"),
    rc_parse_toml_lock(file.path(project, "uv.lock"), "uv.lock"),
    rc_parse_pipfile(path)
  )
  python$ecosystem <- rep("PyPI", nrow(python))
  pkgs <- rbind(cran, python)
  if (!nrow(pkgs)) {
    return(rc_empty_findings())
  }
  key <- paste(pkgs$package, pkgs$ecosystem, sep = "\u0001")
  pkgs <- pkgs[!duplicated(key, fromLast = TRUE),
               c("package", "version", "ecosystem"), drop = FALSE]
  rownames(pkgs) <- NULL
  query <- getOption("rcanary.osv_query", rc_osv_query)
  query(pkgs)
}
