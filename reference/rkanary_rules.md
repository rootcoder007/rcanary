# Rule catalogue

The rules RKanary applies, their CWE mapping and their default severity.
Rule identifiers are stable: suppressions name them, so they do not
change between releases.

## Usage

``` r
rkanary_rules()
```

## Value

A data frame with one row per rule.

## Examples

``` r
rules <- rkanary_rules()
rules[rules$level == "error", c("id", "slug", "cwe")]
#>         id                              slug      cwe
#> 5   RC4605              tainted-library-load  CWE-114
#> 14  RC4614              hardcoded-crypto-key  CWE-321
#> 16  RC4616                        fixed-seed  CWE-336
#> 23  RC4623             untrusted-search-path  CWE-426
#> 28  RC1001                 command-injection   CWE-78
#> 29  RC1002                    eval-injection   CWE-95
#> 30  RC1003                     sql-injection   CWE-89
#> 32  RC1005            unsafe-deserialization  CWE-502
#> 33  RC1006                  hardcoded-secret  CWE-798
#> 35  RC1008           dynamic-cpp-compilation   CWE-94
#> 40  RC3001                              gets  CWE-242
#> 43  RC3004                     format-string  CWE-134
#> 44  RC3005               c-command-injection   CWE-78
#> 46  RC1009                          zip-slip   CWE-22
#> 47  RC1010              tls-verification-off  CWE-295
#> 51  RC1014                         shiny-xss   CWE-79
#> 52  RC1015                              ssrf  CWE-918
#> 57  RC5004                  write-what-where  CWE-123
#> 59  RC5006            buffer-overread-length  CWE-126
#> 79  RC5026                  format-arg-count  CWE-234
#> 81  RC5028              chroot-without-chdir  CWE-243
#> 83  RC5030      exception-crosses-c-boundary  CWE-248
#> 85  RC5032              privilege-drop-order  CWE-271
#> 87  RC5034                  unchecked-setuid  CWE-273
#> 90  RC5037             broken-chain-of-trust  CWE-296
#> 91  RC5038               cert-expiry-ignored  CWE-298
#> 97  RC5044               missing-crypto-step  CWE-325
#> 99  RC5046          unchecked-entropy-source  CWE-333
#> 101 RC5048              verify-result-truthy  CWE-347
#> 105 RC5052                   r-api-in-thread  CWE-366
#> 106 RC5053        nonatomic-privilege-switch  CWE-368
#> 117 RC5064                       double-free  CWE-415
#> 118 RC5065                    use-after-free  CWE-416
#> 137 RC5084              return-stack-address  CWE-562
#> 138 RC5085       unsynchronized-shared-write  CWE-567
#> 142 RC5089                     free-non-heap  CWE-590
#> 145 RC5092    string-literal-pointer-compare  CWE-597
#> 149 RC5096             privileged-api-misuse  CWE-648
#> 152 RC5099             wrong-phase-operation  CWE-666
#> 153 RC5100                 lock-not-released  CWE-667
#> 155 RC5102                 use-after-release  CWE-672
#> 160 RC5107               unchecked-sexp-type  CWE-686
#> 168 RC5115               free-offset-pointer  CWE-761
#> 169 RC5116                mismatched-dealloc  CWE-762
#> 170 RC5117              free-invalid-pointer  CWE-763
#> 171 RC5118                       double-lock  CWE-764
#> 172 RC5119                     double-unlock  CWE-765
#> 178 RC5125     ioctl-method-neither-unprobed  CWE-781
#> 181 RC5128              path-fn-small-buffer  CWE-785
#> 182 RC5129             buffer-underrun-index  CWE-786
#> 183 RC5130               out-of-bounds-write  CWE-787
#> 184 RC5131               buffer-overread-end  CWE-788
#> 185 RC5132                  wrong-length-arg  CWE-805
#> 186 RC5133             copy-uses-source-size  CWE-806
#> 188 RC5135           untrusted-pointer-deref  CWE-822
#> 189 RC5136          unchecked-pointer-offset  CWE-823
#> 190 RC5137                    uninit-pointer  CWE-824
#> 191 RC5138                 premature-release  CWE-826
#> 193 RC5140               unlock-without-lock  CWE-832
#> 196 RC5143               sexp-type-unchecked  CWE-843
#> 197 RC5144                uninitialized-read  CWE-908
#> 199 RC5146                   use-after-close  CWE-910
#> 200 RC5147                 protect-imbalance  CWE-911
#> 246 RC7019         unprotected-admin-channel  CWE-419
#> 248 RC7021             wrong-handler-mapping  CWE-430
#> 258 RC7031                 shell-in-web-root  CWE-553
#> 259 RC7032         plaintext-config-password  CWE-555
#> 272 RC8004            hdl-lock-bit-clearable CWE-1231
#> 273 RC8005 hdl-lock-lost-on-power-transition CWE-1232
#> 275 RC8007          hdl-debug-overrides-lock CWE-1234
#> 277 RC8009        hdl-fuse-readable-in-debug CWE-1243
#> 291 RC8023         hdl-security-reg-no-reset CWE-1271
#> 294 RC8026                 hdl-hardcoded-key CWE-1278
#> 297 RC8029       hdl-mutable-measurement-reg CWE-1283
#> 298 RC8030       hdl-id-decode-default-allow CWE-1290
#> 301 RC8033   hdl-unprotected-alternate-write CWE-1299
#> 307 RC8039          hdl-runtime-debug-enable CWE-1313
#> 312 RC8044              svn-rollback-allowed CWE-1328
#> 316 RC8048                default-crypto-key CWE-1394
#> 326 RC8058          hdl-write-once-clearable CWE-1224
#> 330 RC8062           hdl-debug-exposes-asset CWE-1244
#> 333 RC8065         write-and-execute-mapping CWE-1252
#> 335 RC8067         hdl-token-reg-unprotected CWE-1259
#> 339 RC8071      hdl-shared-unlock-credential CWE-1273
#> 341 RC8073            hdl-access-after-asset CWE-1280
#> 351 RC8083       hdl-crypto-intermediate-out CWE-1431
#> 360 RC6407           process-exit-in-library  CWE-382
#> 362 RC6409                  session-fixation  CWE-384
#> 395 RC6442                  xquery-injection  CWE-652
#> 397 RC6444     expression-language-injection  CWE-917
#> 406 RC6453           hibernate-hql-injection  CWE-564
#> 411 RC6805          activex-dangerous-method  CWE-618
#> 412 RC6806               variable-extraction  CWE-621
#> 413 RC6807        activex-safe-for-scripting  CWE-623
#> 415 RC6809      longjmp-over-cpp-destructors  CWE-705
#> 428 RC6822             php-include-injection   CWE-98
#> 429 RC6823               php-extract-request  CWE-473
#> 431 RC6825                        exec-regex  CWE-624
#> 433 RC6827             dynamic-variable-name  CWE-627
#> 448 RC4013             header-crlf-injection  CWE-144
#> 449 RC4014             mail-header-injection  CWE-145
#> 454 RC4019           glue-template-injection  CWE-153
#> 497 RC4062             secret-in-config-file  CWE-260
#> 505 RC4070            assumed-immutable-auth  CWE-302
#> 510 RC4075                       fixed-nonce  CWE-323
#> 511 RC4076                predictable-cbc-iv  CWE-329
#> 525 RC4090             upload-dangerous-type  CWE-434
#> 526 RC4091                  unintended-proxy  CWE-441
#> 536 RC4101           tainted-function-lookup  CWE-470
#> 545 RC4110        download-without-integrity  CWE-494
#> 548 RC4113         obfuscated-code-execution  CWE-506
#> 551 RC4116                  self-propagation  CWE-509
#> 552 RC4117                  backdoor-compare  CWE-510
#> 554 RC4119       sensitive-data-exfiltration  CWE-512
#> 558 RC4123             credentials-over-http  CWE-523
#> 579 RC4144                               xxe  CWE-611
#> 582 RC4147                 fail-open-handler  CWE-636
#> 586 RC4151               weak-password-reset  CWE-640
#> 588 RC4153                   xpath-injection  CWE-643
#> 602 RC4167        exposed-dangerous-endpoint  CWE-749
#> 606 RC4171            unsalted-password-hash  CWE-759
#> 607 RC4172                  predictable-salt  CWE-760
#> 611 RC4176              xml-entity-expansion  CWE-776
#> 623 RC4188          untrusted-code-inclusion  CWE-829
#> 625 RC4190             pass-the-hash-compare  CWE-836
#> 629 RC4194   user-controlled-role-assignment  CWE-842
#> 632 RC4197             tainted-variable-name  CWE-914
#> 633 RC4198                   mass-assignment  CWE-915
#> 640 RC4205             query-logic-injection  CWE-943
#> 685 RC4250                template-injection CWE-1336
#> 688 RC4253                default-credential CWE-1392
#> 689 RC4254                  default-password CWE-1393
#> 690 RC4255                llm-output-to-sink CWE-1426
#> 711 RC7713             vulnerable-dependency CWE-1395
#> 715 RC7717            aspnet-config-password   CWE-13
#> 718 RC6001                join-absolute-path  CWE-160
#> 725 RC6008                 auth-step-skipped  CWE-304
#> 734 RC6017                     csrf-disabled  CWE-352
#> 746 RC6029                  client-side-auth  CWE-603
#> 748 RC6031               prototype-pollution CWE-1321
#> 752 RC6035       credential-expiry-unchecked CWE-1469
#> 767 RC7513               call-arity-mismatch  CWE-233
```
