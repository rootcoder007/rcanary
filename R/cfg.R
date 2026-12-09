# SPDX-License-Identifier: LicenseRef-Proprietary

# Control-flow graph, reaching definitions and backward slicing.
#
# Nodes are statement-level: a simple expression is one node, an `if` node
# carries its condition, a loop node carries its sequence or condition, and
# branch and body statements are their own nodes. That is enough for a
# def-use slice and keeps the graph readable.
#
# Ceiling: intra-procedural only. A call is one node; the callee's slice is
# available separately through its own CFG. Control dependence on request is a
# conservative over-approximation (see rc_control_nodes), so the result is
# still narrower than FlowR's full slice.

rc_entry_node <- -1L
rc_exit_node <- -2L

rc_cfg_new <- function() {
  e <- new.env(parent = emptyenv())
  e$edges <- list()
  e
}

rc_cfg_link <- function(g, from, to) {
  if (!length(from) || !length(to)) {
    return(invisible(NULL))
  }
  for (a in from) {
    for (b in to) {
      g$edges[[length(g$edges) + 1L]] <- c(a, b)
    }
  }
  invisible(NULL)
}


# Returns list(outs, breaks, nexts). `outs` are the nodes that fall through.
rc_cfg_stmt <- function(g, ast, id, cur) {
  tok <- rc_tok(ast, id)
  kids <- rc_kids(ast, id)
  toks <- rc_tok(ast, kids)

  if ("'{'" %in% toks) {
    stmts <- kids[toks == "expr"]
    cur2 <- cur
    breaks <- integer()
    nexts <- integer()
    for (stmt in stmts) {
      res <- rc_cfg_stmt(g, ast, stmt, cur2)
      cur2 <- res$outs
      breaks <- c(breaks, res$breaks)
      nexts <- c(nexts, res$nexts)
    }
    return(list(outs = cur2, breaks = breaks, nexts = nexts))
  }

  if ("IF" %in% toks) {
    cond <- kids[toks == "expr"][[1L]]
    rc_cfg_link(g, cur, id)
    cond_out <- rc_cfg_stmt(g, ast, cond, id)$outs
    rp <- which(toks == "')'")
    branches <- if (length(rp)) kids[seq.int(rp[[length(rp)]] + 1L, length(kids))] else integer()
    branches <- branches[rc_tok(ast, branches) == "expr"]
    if (!length(branches)) {
      return(list(outs = cond_out, breaks = integer(), nexts = integer()))
    }
    outs <- integer()
    breaks <- integer()
    nexts <- integer()
    for (branch in branches) {
      from <- if (length(cond_out)) cond_out[[1L]] else id
      res <- rc_cfg_stmt(g, ast, branch, from)
      outs <- c(outs, res$outs)
      breaks <- c(breaks, res$breaks)
      nexts <- c(nexts, res$nexts)
    }
    if (length(branches) == 1L) {
      outs <- c(outs, cond_out)
    }
    return(list(outs = outs, breaks = breaks, nexts = nexts))
  }

  if ("FOR" %in% toks || "WHILE" %in% toks || "REPEAT" %in% toks) {
    rc_cfg_link(g, cur, id)
    exprs <- kids[toks == "expr"]
    body <- exprs[[length(exprs)]]
    if (length(exprs) > 1L) {
      rc_cfg_stmt(g, ast, exprs[[1L]], id)
    }
    res <- rc_cfg_stmt(g, ast, body, id)
    rc_cfg_link(g, res$outs, id)
    rc_cfg_link(g, res$nexts, id)
    return(list(outs = c(id, res$breaks), breaks = integer(), nexts = integer()))
  }

  if (identical(tok, "expr") && any(toks == "expr") && length(toks) == 1L) {
    return(rc_cfg_stmt(g, ast, kids[[1L]], cur))
  }

  if (rc_is_break(ast, id)) {
    return(list(outs = integer(), breaks = cur, nexts = integer()))
  }
  if (rc_is_next(ast, id)) {
    return(list(outs = integer(), breaks = integer(), nexts = cur))
  }
  if (rc_is_return(ast, id)) {
    rc_cfg_link(g, cur, id)
    rc_cfg_link(g, id, rc_exit_node)
    return(list(outs = integer(), breaks = integer(), nexts = integer()))
  }

  rc_cfg_link(g, cur, id)
  list(outs = id, breaks = integer(), nexts = integer())
}

rc_is_break <- function(ast, id) {
  identical(rc_tok(ast, id), "expr") &&
    any(rc_tok(ast, rc_kids(ast, id)) == "BREAK")
}

rc_is_next <- function(ast, id) {
  identical(rc_tok(ast, id), "expr") && any(rc_tok(ast, rc_kids(ast, id)) == "NEXT")
}

rc_is_return <- function(ast, id) {
  if (!identical(rc_tok(ast, id), "expr") || !rc_is_call(ast, id)) {
    return(FALSE)
  }
  info <- rc_callee(ast, id)
  !is.null(info) && identical(info$name, "return") && !isTRUE(info$method)
}

# Build the graph. `body` is a function body or a top-level expression.
rc_cfg <- function(ast, body) {
  g <- rc_cfg_new()
  cur <- rc_entry_node
  breaks <- integer()
  nexts <- integer()
  for (stmt in body) {
    res <- rc_cfg_stmt(g, ast, stmt, cur)
    cur <- res$outs
    breaks <- c(breaks, res$breaks)
    nexts <- c(nexts, res$nexts)
  }
  rc_cfg_link(g, cur, rc_exit_node)
  rc_cfg_link(g, breaks, rc_exit_node)
  rc_cfg_link(g, nexts, rc_exit_node)
  edges <- if (length(g$edges)) {
    do.call(rbind, lapply(g$edges, function(e) data.frame(from = e[[1L]], to = e[[2L]])))
  } else {
    data.frame(from = integer(), to = integer())
  }
  nodes <- setdiff(unique(c(edges$from, edges$to)),
                   c(rc_entry_node, rc_exit_node))
  list(edges = edges, nodes = nodes)
}

# The subtree that carries the node's own condition, or the node itself.
rc_node_exprs <- function(ast, id) {
  kids <- rc_kids(ast, id)
  toks <- rc_tok(ast, kids)
  if ("IF" %in% toks || "WHILE" %in% toks) {
    return(kids[toks == "expr"][[1L]])
  }
  if ("FOR" %in% toks) {
    cond <- kids[toks == "forcond"]
    if (length(cond)) {
      inner <- rc_kids(ast, cond[[1L]])
      seq_expr <- inner[rc_tok(ast, inner) == "expr"]
      if (length(seq_expr)) {
        return(seq_expr[[1L]])
      }
    }
  }
  id
}

rc_symbol_ids <- function(ast, id) {
  out <- integer()
  stack <- id
  while (length(stack)) {
    cur <- stack[[1L]]
    stack <- stack[-1L]
    if (identical(rc_tok(ast, cur), "SYMBOL")) {
      out <- c(out, cur)
    }
    if (!rc_is_function(ast, cur)) {
      stack <- c(rc_kids(ast, cur), stack)
    }
  }
  out
}

rc_def_use <- function(ast, node) {
  root <- rc_node_exprs(ast, node)
  defs <- character()
  kids <- rc_kids(ast, node)
  toks <- rc_tok(ast, kids)
  if ("FOR" %in% toks) {
    cond <- kids[toks == "forcond"]
    if (length(cond)) {
      inner <- rc_kids(ast, cond[[1L]])
      sym <- inner[rc_tok(ast, inner) == "SYMBOL"]
      if (length(sym)) {
        defs <- c(defs, rc_txt(ast, sym[[1L]]))
      }
    }
  }
  targets <- integer()
  stack <- root
  while (length(stack)) {
    cur <- stack[[1L]]
    stack <- stack[-1L]
    def <- rc_assign_info(ast, cur)
    if (!is.null(def) && !is.na(def$var)) {
      defs <- c(defs, def$var)
      target <- rc_kids(ast, cur)
      toks <- rc_tok(ast, target)
      op <- which(toks %in% c("LEFT_ASSIGN", "EQ_ASSIGN", "RIGHT_ASSIGN"))
      if (length(op)) {
        tgt <- if (toks[[op[[1L]]]] == "RIGHT_ASSIGN") {
          target[[op[[1L]] + 1L]]
        } else {
          target[[op[[1L]] - 1L]]
        }
        targets <- c(targets, rc_symbol_ids(ast, tgt))
      }
    }
    if (!rc_is_function(ast, cur)) {
      stack <- c(rc_kids(ast, cur), stack)
    }
  }
  uses <- setdiff(rc_symbol_ids(ast, root), targets)
  list(defs = unique(defs), uses = unique(rc_txt(ast, uses)))
}

# Reaching definitions over the CFG, returning the definition node that
# reaches each use at each node.
rc_reaching <- function(ast, cfg) {
  nodes <- cfg$nodes
  if (!length(nodes)) {
    return(list(defs = list(), in_defs = list()))
  }
  defs <- lapply(nodes, function(n) rc_def_use(ast, n))
  names(defs) <- as.character(nodes)
  def_nodes <- integer()
  def_vars <- character()
  for (n in nodes) {
    for (v in defs[[as.character(n)]]$defs) {
      def_nodes <- c(def_nodes, n)
      def_vars <- c(def_vars, v)
    }
  }
  n_defs <- length(def_nodes)
  if (!n_defs) {
    return(list(defs = defs, in_defs = stats::setNames(rep(list(list()), length(nodes)),
                                                       as.character(nodes))))
  }
  gen <- vector("list", length(nodes))
  kill <- vector("list", length(nodes))
  names(gen) <- names(kill) <- as.character(nodes)
  for (i in seq_along(nodes)) {
    n <- nodes[[i]]
    gen[[i]] <- def_nodes == n
    kill[[i]] <- def_vars %in% defs[[as.character(n)]]$defs
  }
  incoming <- stats::setNames(rep(list(logical(n_defs)), length(nodes)), as.character(nodes))
  outgoing <- incoming
  preds <- split(cfg$edges$from, cfg$edges$to)
  for (pass in seq_len(50L)) {
    changed <- FALSE
    for (i in seq_along(nodes)) {
      n <- nodes[[i]]
      p <- intersect(preds[[as.character(n)]], nodes)
      inn <- if (is.null(p) || !length(p)) {
        logical(n_defs)
      } else {
        Reduce(`|`, outgoing[as.character(p)], logical(n_defs))
      }
      out <- gen[[i]] | (inn & !kill[[i]])
      if (!identical(inn, incoming[[i]]) || !identical(out, outgoing[[i]])) {
        incoming[[i]] <- inn
        outgoing[[i]] <- out
        changed <- TRUE
      }
    }
    if (!changed) {
      break
    }
  }
  in_defs <- lapply(seq_along(nodes), function(i) {
    hit <- which(incoming[[i]])
    split(def_nodes[hit], def_vars[hit])
  })
  names(in_defs) <- as.character(nodes)
  list(defs = defs, in_defs = in_defs)
}

# Backward data slice from one node.
rc_slice_nodes <- function(cfg, reaching, target) {
  keep <- integer()
  queue <- target
  seen <- integer()
  while (length(queue)) {
    n <- queue[[1L]]
    queue <- queue[-1L]
    if (n %in% seen) {
      next
    }
    seen <- c(seen, n)
    uses <- reaching$defs[[as.character(n)]]$uses
    if (!length(uses)) {
      next
    }
    hit <- reaching$in_defs[[as.character(n)]]
    for (v in uses) {
      d <- hit[[v]]
      if (is.null(d)) {
        next
      }
      keep <- c(keep, d)
      queue <- c(queue, d)
    }
  }
  unique(keep)
}

# Conservative control dependence: walk the CFG backwards from the target to
# the entry and collect a predicate for every node with more than one outgoing
# edge, i.e. an `if` condition or a loop header. This over-approximates a
# post-dominator test on purpose: any guard that is a backward CFG ancestor of
# the target is kept even if some path from it bypasses the target, so the
# slice can be wider than a true control-dependence slice but never narrower.
# Each entry is list(header, pred): the guarding statement and the predicate
# (condition or sequence) expression node to report.
rc_control_nodes <- function(ast, cfg, target) {
  preds <- split(cfg$edges$from, cfg$edges$to)
  out_deg <- table(cfg$edges$from)
  out <- list()
  queue <- target
  seen <- integer()
  while (length(queue)) {
    n <- queue[[1L]]
    queue <- queue[-1L]
    if (n %in% seen || n == rc_entry_node) {
      next
    }
    seen <- c(seen, n)
    p <- preds[[as.character(n)]]
    if (length(p)) {
      queue <- c(queue, p)
    }
    deg <- out_deg[as.character(n)]
    if (!is.null(deg) && !is.na(deg) && deg > 1L) {
      out[[length(out) + 1L]] <- list(header = rc_branch_header(ast, cfg, n),
                                      pred = rc_node_exprs(ast, n))
    }
  }
  out
}

# The statement that owns a branch node: an `if`'s condition belongs to its
# `if` node, a loop header is its own.
rc_branch_header <- function(ast, cfg, n) {
  parent <- unname(ast$parent[as.character(n)])
  if (is.null(parent) || is.na(parent) || !(parent %in% cfg$nodes)) {
    return(n)
  }
  if ("IF" %in% rc_tok(ast, rc_kids(ast, parent))) {
    return(parent)
  }
  n
}

rc_enclosing_scope <- function(ast, id) {
  cur <- id
  while (TRUE) {
    parent <- unname(ast$parent[as.character(cur)])
    if (is.null(parent) || is.na(parent) || parent == 0L) {
      return(list(body = ast$roots, root = cur))
    }
    if (rc_is_function(ast, parent)) {
      return(list(body = rc_kids(ast, parent)[[length(rc_kids(ast, parent))]],
                  root = parent))
    }
    cur <- parent
  }
}

rc_statement_node <- function(ast, cfg, id) {
  cur <- id
  while (TRUE) {
    if (cur %in% cfg$nodes) {
      return(cur)
    }
    parent <- unname(ast$parent[as.character(cur)])
    if (is.null(parent) || is.na(parent) || parent == 0L) {
      return(NA_integer_)
    }
    cur <- parent
  }
}

#' Program slice for a position in an R file
#'
#' Builds the control-flow graph of the enclosing function and returns the
#' statements whose definitions reach the expression at `line` and `col`.
#' With `control = TRUE` the slice also carries the conditions and loop
#' headers that guard the target, using a conservative backward walk of the
#' CFG, so it over-approximates control dependence.
#'
#' @param path R source file.
#' @param line Line number inside the file.
#' @param col Column number. The first expression covering the position is
#'   used.
#' @param control Include the predicates that guard the target. Set to `FALSE`
#'   for the data slice only.
#' @return A data frame with `line`, `col` and `text`, one row per statement
#'   in the slice.
#' @examples
#' file <- tempfile(fileext = ".R")
#' writeLines(c("x <- commandArgs(TRUE)", "y <- 1", "system(x)"), file)
#' rcanary_slice(file, 3)
#' @export
rcanary_slice <- function(path, line, col = 1L, control = TRUE) {
  lines <- readLines(path, warn = FALSE, encoding = "UTF-8")
  ast <- rcanary_parse(paste(lines, collapse = "\n"), file = path)
  target <- rc_node_at(ast, line, col)
  if (is.na(target)) {
    stop("no expression at that position", call. = FALSE)
  }
  scope <- rc_enclosing_scope(ast, target)
  cfg <- rc_cfg(ast, scope$body)
  node <- rc_statement_node(ast, cfg, target)
  if (is.na(node)) {
    stop("position is not inside a statement", call. = FALSE)
  }
  reaching <- rc_reaching(ast, cfg)
  keep <- unique(c(rc_slice_nodes(cfg, reaching, node), node))
  if (isTRUE(control)) {
    for (ctrl in rc_control_nodes(ast, cfg, node)) {
      # A guard already in the slice as a statement node carries its own text,
      # so only add the predicate when its header is missing.
      if (!(ctrl$header %in% keep)) {
        keep <- c(keep, ctrl$pred)
      }
    }
  }
  keep <- unique(keep)
  keep <- keep[order(
    vapply(keep, function(n) rc_line(ast, n), integer(1)),
    vapply(keep, function(n) rc_col(ast, n), integer(1))
  )]
  data.frame(
    line = vapply(keep, function(n) rc_line(ast, n), integer(1)),
    col = vapply(keep, function(n) rc_col(ast, n), integer(1)),
    text = vapply(keep, function(n) {
      if (rc_line(ast, n) <= length(lines)) trimws(lines[[rc_line(ast, n)]]) else ""
    }, character(1)),
    stringsAsFactors = FALSE
  )
}

# Innermost expression whose range contains line/col.
rc_node_at <- function(ast, line, col) {
  pd <- ast$pd
  same <- which(pd$line1 == line & pd$token == "expr")
  if (length(same)) {
    inside <- same[pd$col1[same] <= col & pd$line2[same] >= line]
    cand <- if (length(inside)) {
      inside
    } else {
      after <- same[pd$col1[same] >= col]
      if (length(after)) after else same
    }
  } else {
    cand <- which(
      pd$line1 <= line & pd$line2 >= line & pd$token == "expr"
    )
  }
  if (!length(cand)) {
    return(NA_integer_)
  }
  size <- (pd$line2[cand] - pd$line1[cand]) * 1000 +
    (pd$col2[cand] - pd$col1[cand])
  pd$id[cand[which.min(size)]]
}
