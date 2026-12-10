# SPDX-License-Identifier: LicenseRef-Proprietary

#' Command-line entry point
#'
#' Runs \code{scan}, \code{rules} or \code{version} from \code{commandArgs()}. The installed
#' `exec/rcanary` wrapper calls this function, and so does
#' `Rscript -e 'rcanary::rcanary_main()' scan .`.
#'
#' @param args Character vector of arguments, as Rscript passes them.
#' @return `rcanary_main()` exits with a status; `rcanary_cli()` returns the
#'   status as an integer so it can be tested.
#' @examples
#' rcanary_cli("--version")
#' @export
rcanary_main <- function(args = commandArgs(trailingOnly = TRUE)) {
  quit(save = "no", status = rcanary_cli(args)) # rcanary: ignore RC6407
}

#' @rdname rcanary_main
#' @export
rcanary_cli <- function(args = commandArgs(trailingOnly = TRUE)) {
  if (length(args) && identical(args[[1L]], "--args")) {
    args <- args[-1L]
  }
  if (!length(args) || args[[1L]] %in% c("-h", "--help", "help")) {
    cat(rc_usage())
    return(0L)
  }
  if (args[[1L]] %in% c("-v", "--version", "version")) {
    cat("rcanary ", rc_version(), "\n", sep = "")
    return(0L)
  }
  if (identical(args[[1L]], "rules")) {
    print(rcanary_rules()[, c("id", "slug", "level", "cwe")], row.names = FALSE)
    return(0L)
  }
  if (identical(args[[1L]], "slice")) {
    if (length(args) < 2L) {
      return(rc_fail("slice needs PATH:LINE[:COL]"))
    }
    parts <- strsplit(args[[2L]], ":", fixed = TRUE)[[1L]]
    line <- suppressWarnings(as.integer(parts[[length(parts)]]))
    if (length(parts) < 2L || is.na(line)) {
      return(rc_fail("slice needs PATH:LINE[:COL]"))
    }
    rest <- parts[-length(parts)]
    col <- 1L
    if (length(rest) >= 2L) {
      maybe_col <- suppressWarnings(as.integer(rest[[length(rest)]]))
      if (!is.na(maybe_col)) {
        col <- maybe_col
        rest <- rest[-length(rest)]
      }
    }
    path <- paste(rest, collapse = ":")
    out <- tryCatch(
      rcanary_slice(path, line, col),
      error = function(e) e
    )
    if (inherits(out, "error")) {
      return(rc_fail(conditionMessage(out)))
    }
    print(out, row.names = FALSE)
    return(0L)
  }
  if (identical(args[[1L]], "sca")) {
    path <- if (length(args) >= 2L) args[[2L]] else "."
    out <- tryCatch(rcanary_sca(path), error = function(e) e)
    if (inherits(out, "error")) {
      return(rc_fail(conditionMessage(out)))
    }
    if (!nrow(out)) {
      cat("rcanary: no known vulnerabilities in declared dependencies\n")
      return(0L)
    }
    print(out, row.names = FALSE)
    return(1L)
  }
  if (identical(args[[1L]], "scan")) {
    args <- args[-1L]
  }

  opts <- list(
    format = "text", output = NULL, include = NULL, exclude = NULL,
    min_level = "note", ignore = TRUE, exclude_path = NULL,
    exit_zero = FALSE, quiet = TRUE, quality = FALSE
  )
  paths <- character()
  i <- 1L
  while (i <= length(args)) {
    arg <- args[[i]]
    value_flags <- c("--format", "--output", "--include", "--exclude",
                     "--min-level", "--exclude-path")
    if (arg %in% value_flags) {
      if (i == length(args)) {
        return(rc_fail(paste(arg, "needs a value")))
      }
      value <- args[[i + 1L]]
      key <- switch(arg,
        "--format" = "format", "--output" = "output",
        "--include" = "include", "--exclude" = "exclude",
        "--min-level" = "min_level", "--exclude-path" = "exclude_path"
      )
      opts[[key]] <- value
      i <- i + 2L
    } else if (identical(arg, "--no-ignore")) {
      opts$ignore <- FALSE
      i <- i + 1L
    } else if (identical(arg, "--exit-zero")) {
      opts$exit_zero <- TRUE
      i <- i + 1L
    } else if (identical(arg, "--quality")) {
      opts$quality <- TRUE
      i <- i + 1L
    } else if (identical(arg, "--verbose")) {
      opts$quiet <- FALSE
      i <- i + 1L
    } else if (identical(arg, "--quiet")) {
      opts$quiet <- TRUE
      i <- i + 1L
    } else if (startsWith(arg, "-")) {
      return(rc_fail(paste("unknown option", arg)))
    } else {
      paths <- c(paths, arg)
      i <- i + 1L
    }
  }
  if (!length(paths)) {
    paths <- "."
  }
  formats <- c("text", "sarif", "json", "github", "gitlab")
  if (!opts$format %in% formats) {
    return(rc_fail(paste("unknown format", opts$format)))
  }
  if (!opts$min_level %in% c("note", "warning", "error")) {
    return(rc_fail(paste("unknown level", opts$min_level)))
  }

  result <- tryCatch(
    rcanary_scan(
      paths,
      include = rc_split(opts$include),
      quality = opts$quality,
      exclude = rc_split(opts$exclude),
      min_level = opts$min_level,
      ignore = opts$ignore,
      exclude_path = opts$exclude_path,
      quiet = opts$quiet
    ),
    error = function(e) e
  )
  if (inherits(result, "error")) {
    return(rc_fail(conditionMessage(result)))
  }

  text <- switch(opts$format,
    sarif = rc_to_json(rcanary_sarif(result)),
    json = rc_to_json(list(
      version = result$version,
      files = as.list(result$files),
      findings = rc_rows(result$findings),
      errors = rc_rows(result$errors),
      needs_confirmation = rc_rows(result$checklist)
    )),
    github = rcanary_annotations(result),
    gitlab = rc_to_json(rcanary_gitlab(result)),
    text = rcanary_text(result)
  )

  if (is.null(opts$output)) {
    cat(text)
  } else {
    writeLines(text, opts$output, useBytes = TRUE)
  }
  if (opts$exit_zero || (!nrow(result$findings) && !nrow(result$errors))) {
    0L
  } else {
    1L
  }
}

rc_fail <- function(message) {
  cat("rcanary:", message, "\n\n", rc_usage(), sep = "")
  2L
}

rc_split <- function(x) {
  if (is.null(x)) {
    return(NULL)
  }
  trimws(strsplit(x, ",", fixed = TRUE)[[1L]])
}

rc_rows <- function(df) {
  lapply(seq_len(nrow(df)), function(i) as.list(df[i, , drop = FALSE]))
}

rc_usage <- function() {
  paste0(
    "usage: rcanary scan [PATH...] [options]\n",
    "       rcanary slice PATH:LINE[:COL]\n",
    "       rcanary sca [PATH]\n",
    "       rcanary rules\n",
    "       rcanary --version\n\n",
    "options:\n",
    "  --format text|sarif|json|github|gitlab  output format (default: text)\n",
    "  --output FILE                           write the report to FILE\n",
    "  --include RC1001,RC1002                 report only these rules\n",
    "  --exclude RC1004                        drop these rules\n",
    "  --min-level note|warning|error          minimum severity (default: note)\n",
    "  --exclude-path REGEX                    skip paths matching REGEX\n",
    "  --no-ignore                             ignore '# rcanary: ignore' comments\n",
    "  --exit-zero                             exit 0 even with findings\n",
    "  --quality                               also run the code-quality rules\n",
    "  --verbose                               print progress\n\n",
    "exit status: 0 clean, 1 findings, 2 usage error\n"
  )
}
