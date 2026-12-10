# SPDX-License-Identifier: LicenseRef-Proprietary

#' Convert a scan result to SARIF 2.1.0
#'
#' The output is the format GitHub code scanning and most SARIF viewers
#' consume. Upload it with `github/codeql-action/upload-sarif`.
#'
#' @param result A \code{rcanary_result} from \code{\link{rcanary_scan}}.
#' @return A SARIF document as an R list.
#' @examples
#' dir <- tempfile()
#' dir.create(dir)
#' writeLines("system(commandArgs(TRUE))", file.path(dir, "a.R"))
#' sarif <- rcanary_sarif(rcanary_scan(dir, quiet = TRUE))
#' sarif$version
#' @export
rcanary_sarif <- function(result) {
  findings <- result$findings
  rules <- result$rules
  index <- stats::setNames(seq_len(nrow(rules)) - 1L, rules$id)

  rule_objects <- lapply(seq_len(nrow(rules)), function(i) {
    rule <- rules[i, , drop = FALSE]
    list(
      id = rule$id,
      name = rule$slug,
      shortDescription = list(text = rule$title),
      fullDescription = list(text = rule$description),
      help = list(text = paste(rule$description, rule$cwe)),
      helpUri = sprintf(
        "https://github.com/rootcoder007/rcanary/blob/main/docs/rules/%s.md",
        rule$slug
      ),
      defaultConfiguration = list(level = rule$level),
      properties = list(
        tags = c("security", "R", sprintf("external/cwe/%s", tolower(rule$cwe))),
        precision = rule$precision,
        `security-severity` = format(rule$severity, nsmall = 1, trim = TRUE)
      )
    )
  })

  results <- lapply(seq_len(nrow(findings)), function(i) {
    finding <- findings[i, , drop = FALSE]
    region <- list(
      startLine = finding$line,
      startColumn = finding$col,
      endLine = max(finding$end_line, finding$line),
      endColumn = max(finding$end_col, finding$col) + 1L
    )
    if (nzchar(finding$snippet)) {
      region$snippet <- list(text = finding$snippet)
    }
    list(
      ruleId = finding$rule,
      ruleIndex = unname(index[[finding$rule]]),
      level = finding$level,
      message = list(text = finding$message),
      locations = list(list(
        physicalLocation = list(
          artifactLocation = list(uri = finding$file),
          region = region
        )
      )),
      partialFingerprints = list(
        primaryLocationLineHash = finding$fingerprint
      )
    )
  })

  list(
    `$schema` = "https://json.schemastore.org/sarif-2.1.0.json",
    version = "2.1.0",
    runs = list(list(
      tool = list(driver = list(
        name = "rcanary",
        version = result$version,
        informationUri = "https://github.com/rootcoder007/rcanary",
        rules = rule_objects
      )),
      automationDetails = list(id = "rcanary/"),
      properties = list(needsConfirmation = lapply(seq_len(NROW(result$checklist)), function(i) {
        list(cwe = result$checklist$cwe[[i]], question = result$checklist$question[[i]])
      })),
      invocations = list(list(
        executionSuccessful = nrow(result$errors) == 0L,
        toolExecutionNotifications = lapply(seq_len(nrow(result$errors)), function(i) {
          list(
            level = "error",
            message = list(text = paste(result$errors$file[[i]],
                                        result$errors$message[[i]])),
            locations = list(list(physicalLocation = list(
              artifactLocation = list(uri = result$errors$file[[i]])
            )))
          )
        })
      )),
      results = results
    ))
  )
}

#' Convert a scan result to GitLab SAST JSON
#'
#' GitLab reads this report through `artifacts:reports:sast`.
#'
#' @param result A `rcanary_result`.
#' @return A list shaped like a GitLab SAST report.
#' @examples
#' result <- rcanary_scan(tempdir(), quiet = TRUE)
#' rcanary_gitlab(result)$version
#' @export
rcanary_gitlab <- function(result) {
  findings <- result$findings
  vulnerabilities <- lapply(seq_len(nrow(findings)), function(i) {
    finding <- findings[i, , drop = FALSE]
    cwe <- sub("^CWE-", "", finding$cwe)
    list(
      id = paste0("rcanary-", finding$fingerprint),
      category = "sast",
      name = finding$title,
      message = finding$message,
      description = finding$message,
      severity = switch(finding$level, error = "High", warning = "Medium", "Low"),
      scanner = list(id = "rcanary", name = "rcanary"),
      location = list(
        file = finding$file,
        start_line = finding$line,
        end_line = max(finding$end_line, finding$line)
      ),
      identifiers = list(list(
        type = "cwe",
        name = finding$cwe,
        value = cwe,
        url = paste0("https://cwe.mitre.org/data/definitions/", cwe, ".html")
      ))
    )
  })
  list(
    version = "15.0.0",
    vulnerabilities = vulnerabilities,
    scan = list(
      scanner = list(
        id = "rcanary", name = "rcanary",
        version = result$version, vendor = "rootcoder007"
      ),
      analyzer = list(
        id = "rcanary", name = "rcanary",
        version = result$version, vendor = "rootcoder007"
      ),
      type = "sast",
      status = if (nrow(result$errors)) "failure" else "success"
    )
  )
}

# Text and GitHub Actions output.
rcanary_text <- function(result) {
  findings <- result$findings
  out <- if (!nrow(findings)) {
    sprintf("rcanary: no findings in %d file(s)\n", length(result$files))
  } else {
    lines <- sprintf(
      "%s:%d:%d: %s %s %s",
      findings$file, findings$line, findings$col,
      findings$level, findings$rule, findings$message
    )
    paste0(paste(lines, collapse = "\n"), "\n")
  }
  paste0(out, rc_checklist_text(result))
}

# Weaknesses no rule can decide are listed after every text report, so a
# clean scan never reads as a pass for them.
rc_checklist_text <- function(result) {
  cl <- result$checklist
  if (is.null(cl) || !nrow(cl)) {
    return("")
  }
  paste0(
    sprintf("rcanary: %d weakness(es) need confirmation by a person:\n", nrow(cl)),
    paste(sprintf("  %s %s: %s", cl$cwe, cl$name, cl$question), collapse = "\n"),
    "\n"
  )
}

rcanary_annotations <- function(result) {
  findings <- result$findings
  if (!nrow(findings)) {
    return("")
  }
  level <- unname(c(error = "error", warning = "warning", note = "notice")[
    findings$level
  ])
  lines <- sprintf(
    "::%s file=%s,line=%d,col=%d,endLine=%d,endColumn=%d,title=%s::%s",
    level,
    rc_command_escape(findings$file),
    findings$line, findings$col,
    pmax(findings$end_line, findings$line),
    pmax(findings$end_col, findings$col + 1L),
    rc_command_escape(paste0(findings$rule, " ", findings$title)),
    rc_command_escape(findings$message)
  )
  paste0(paste(lines, collapse = "\n"), "\n")
}

rc_command_escape <- function(x) {
  x <- gsub("%", "%25", x, fixed = TRUE)
  x <- gsub("\r", "%0D", x, fixed = TRUE)
  x <- gsub("\n", "%0A", x, fixed = TRUE)
  gsub(":", "%3A", x, fixed = TRUE)
}

rc_to_json <- function(x, indent = 0L, pretty = TRUE) {
  pad <- if (pretty) strrep("  ", indent) else ""
  pad_in <- if (pretty) strrep("  ", indent + 1L) else ""
  sep <- if (pretty) ",\n" else ","
  colon <- if (pretty) ": " else ":"

  if (is.null(x)) {
    return("null")
  }
  if (is.logical(x) && length(x) == 1L) {
    return(if (is.na(x)) "null" else if (x) "true" else "false")
  }
  if (is.numeric(x) && length(x) == 1L) {
    return(if (is.na(x)) "null" else format(x, scientific = FALSE, trim = TRUE))
  }
  if (is.character(x) && length(x) == 1L) {
    return(rc_json_string(x))
  }
  if (is.atomic(x) && length(x) != 1L) {
    if (!length(x)) {
      return("[]")
    }
    items <- vapply(as.list(x), rc_to_json, character(1),
                    indent = indent + 1L, pretty = pretty)
    if (!pretty) {
      return(paste0("[", paste(items, collapse = ","), "]"))
    }
    return(paste0("[\n", pad_in, paste(items, collapse = sep), "\n", pad, "]"))
  }
  if (is.list(x)) {
    nms <- names(x)
    named <- !is.null(nms) && length(nms) == length(x) && all(nzchar(nms))
    if (!length(x)) {
      return(if (named) "{}" else "[]")
    }
    if (named) {
      items <- vapply(seq_along(x), function(i) {
        paste0(rc_json_string(nms[[i]]), colon,
               rc_to_json(x[[i]], indent + 1L, pretty))
      }, character(1))
      open <- "{"
      close <- "}"
    } else {
      items <- vapply(x, rc_to_json, character(1), indent = indent + 1L, pretty = pretty)
      open <- "["
      close <- "]"
    }
    if (!pretty) {
      return(paste0(open, paste(items, collapse = ","), close))
    }
    return(paste0(open, "\n", pad_in, paste(items, collapse = sep),
                  "\n", pad, close))
  }
  rc_json_string(as.character(x))
}

rc_json_string <- function(x) {
  x <- enc2utf8(as.character(x))
  x <- gsub("\\", "\\\\", x, fixed = TRUE)
  x <- gsub("\"", "\\\"", x, fixed = TRUE)
  x <- gsub("\n", "\\n", x, fixed = TRUE)
  x <- gsub("\r", "\\r", x, fixed = TRUE)
  x <- gsub("\t", "\\t", x, fixed = TRUE)
  paste0("\"", x, "\"")
}
