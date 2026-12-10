# Languages rcanary reads

Languages rcanary reads

## Usage

``` r
rcanary_languages()
```

## Value

A data frame with one row per language: `language`, `parser`
(`"tree-sitter"` when a grammar is vendored, `"lexer"` when only the
comment/string lexer and regular-expression rules apply) and
`extensions`.

## Examples

``` r
rcanary_languages()
#>      language      parser
#> 1           r tree-sitter
#> 2      python tree-sitter
#> 3           c tree-sitter
#> 4         cpp tree-sitter
#> 5  javascript tree-sitter
#> 6  typescript tree-sitter
#> 7        java tree-sitter
#> 8         php tree-sitter
#> 9          go tree-sitter
#> 10       bash tree-sitter
#> 11       rust tree-sitter
#> 12       html tree-sitter
#> 13 dockerfile tree-sitter
#> 14       yaml tree-sitter
#> 15     csharp       lexer
#> 16       ruby       lexer
#> 17    verilog       lexer
#> 18       vhdl       lexer
#> 19     kotlin       lexer
#> 20       perl       lexer
#> 21        sql       lexer
#> 22        xml       lexer
#> 23      nginx       lexer
#> 24     apache       lexer
#> 25        ini       lexer
#> 26 properties       lexer
#> 27       toml       lexer
#> 28       json       lexer
#> 29    systemd       lexer
#> 30       make       lexer
#> 31       text       lexer
#> 32        dcf       lexer
#> 33      swift       lexer
#> 34      scala       lexer
#> 35        hcl       lexer
#> 36     groovy       lexer
#> 37        lua       lexer
#> 38   markdown       lexer
#>                                                 extensions
#> 1                                            qmd r rmd rnw
#> 2                                               py pyi pyw
#> 3                                                        c
#> 4                      c++ cc cpp cxx h hh hpp hxx ino ipp
#> 5                                           cjs js jsx mjs
#> 6                                           cts mts ts tsx
#> 7                                                 java jsp
#> 8                                                php phtml
#> 9                                                       go
#> 10                                         bash ksh sh zsh
#> 11                                                      rs
#> 12 ejs erb hbs htm html j2 jinja jinja2 mustache vue xhtml
#> 13                                              dockerfile
#> 14                                                yaml yml
#> 15                                                      cs
#> 16                                         gemspec rake rb
#> 17                                             sv svh v vh
#> 18                                                vhd vhdl
#> 19                                                  kt kts
#> 20                                                   pl pm
#> 21                                                     sql
#> 22                           config plist xml xsd xsl xslt
#> 23                                                    conf
#> 24                                                htaccess
#> 25                            cfg cnf defs inf ini reg rgs
#> 26                                              properties
#> 27                                                    toml
#> 28                                                    json
#> 29                                    service socket timer
#> 30                                                      mk
#> 31                                                     txt
#> 32                                                        
#> 33                                                   swift
#> 34                                                   scala
#> 35                                                  hcl tf
#> 36                                           gradle groovy
#> 37                                                     lua
#> 38                                         markdown md rst
```
