# SPDX-License-Identifier: LicenseRef-Proprietary

#' Command-line entry point
#'
#' Runs \code{scan}, \code{rules} or \code{version} from \code{commandArgs()}. The installed
#' `exec/quarry` wrapper calls this function, and so does
#' `Rscript -e 'quarry::quarry_main()' scan .`.
#'
#' @param args Character vector of arguments, as Rscript passes them.
#' @return `quarry_main()` exits with a status; `quarry_cli()` returns the
#'   status as an integer so it can be tested.
#' @examples
#' quarry_cli("--version")
#' @export
quarry_main <- function(args = commandArgs(trailingOnly = TRUE)) {
  quit(save = "no", status = quarry_cli(args))
}

#' @rdname quarry_main
#' @export
quarry_cli <- function(args = commandArgs(trailingOnly = TRUE)) {
  if (length(args) && identical(args[[1L]], "--args")) {
    args <- args[-1L]
  }
  if (!length(args) || args[[1L]] %in% c("-h", "--help", "help")) {
    cat(qy_usage())
    return(0L)
  }
  if (args[[1L]] %in% c("-v", "--version", "version")) {
    cat("quarry 0.1.0\n")
    return(0L)
  }
  if (identical(args[[1L]], "rules")) {
    print(quarry_rules()[, c("id", "slug", "level", "cwe")], row.names = FALSE)
    return(0L)
  }
  if (identical(args[[1L]], "scan")) {
    args <- args[-1L]
  }

  opts <- list(
    format = "text", output = NULL, include = NULL, exclude = NULL,
    min_level = "note", ignore = TRUE, exclude_path = NULL,
    exit_zero = FALSE, quiet = TRUE
  )
  paths <- character()
  i <- 1L
  while (i <= length(args)) {
    arg <- args[[i]]
    value_flags <- c("--format", "--output", "--include", "--exclude",
                     "--min-level", "--exclude-path")
    if (arg %in% value_flags) {
      if (i == length(args)) {
        return(qy_fail(paste(arg, "needs a value")))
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
    } else if (identical(arg, "--verbose")) {
      opts$quiet <- FALSE
      i <- i + 1L
    } else if (identical(arg, "--quiet")) {
      opts$quiet <- TRUE
      i <- i + 1L
    } else if (startsWith(arg, "-")) {
      return(qy_fail(paste("unknown option", arg)))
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
    return(qy_fail(paste("unknown format", opts$format)))
  }
  if (!opts$min_level %in% c("note", "warning", "error")) {
    return(qy_fail(paste("unknown level", opts$min_level)))
  }

  result <- tryCatch(
    quarry_scan(
      paths,
      include = qy_split(opts$include),
      exclude = qy_split(opts$exclude),
      min_level = opts$min_level,
      ignore = opts$ignore,
      exclude_path = opts$exclude_path,
      quiet = opts$quiet
    ),
    error = function(e) e
  )
  if (inherits(result, "error")) {
    return(qy_fail(conditionMessage(result)))
  }

  text <- switch(opts$format,
    sarif = qy_to_json(quarry_sarif(result)),
    json = qy_to_json(list(
      version = result$version,
      files = as.list(result$files),
      findings = qy_rows(result$findings),
      errors = qy_rows(result$errors)
    )),
    github = quarry_annotations(result),
    gitlab = qy_to_json(quarry_gitlab(result)),
    text = quarry_text(result)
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

qy_fail <- function(message) {
  cat("quarry:", message, "\n\n", qy_usage(), sep = "")
  2L
}

qy_split <- function(x) {
  if (is.null(x)) {
    return(NULL)
  }
  trimws(strsplit(x, ",", fixed = TRUE)[[1L]])
}

qy_rows <- function(df) {
  lapply(seq_len(nrow(df)), function(i) as.list(df[i, , drop = FALSE]))
}

qy_usage <- function() {
  paste0(
    "usage: quarry scan [PATH...] [options]\n",
    "       quarry rules\n",
    "       quarry --version\n\n",
    "options:\n",
    "  --format text|sarif|json|github|gitlab  output format (default: text)\n",
    "  --output FILE                           write the report to FILE\n",
    "  --include RQ1001,RQ1002                 report only these rules\n",
    "  --exclude RQ1004                        drop these rules\n",
    "  --min-level note|warning|error          minimum severity (default: note)\n",
    "  --exclude-path REGEX                    skip paths matching REGEX\n",
    "  --no-ignore                             ignore '# quarry: ignore' comments\n",
    "  --exit-zero                             exit 0 even with findings\n",
    "  --verbose                               print progress\n\n",
    "exit status: 0 clean, 1 findings, 2 usage error\n"
  )
}
