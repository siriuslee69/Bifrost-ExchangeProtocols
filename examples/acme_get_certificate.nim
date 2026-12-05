## -------------------------------------------------------------------------
## ACME example <- get a certificate for a name, with no certbot
## -------------------------------------------------------------------------
##
## What happens, in the order it happens:
##
##   you ──▶ the CA   "I own example.org, please issue a certificate"
##   the CA ──▶ you   "then answer at http://example.org/.well-known/acme-challenge/<token>
##                     with <token>.<your account key's fingerprint>"
##   you              put that answer where your web server serves it   (the `place` hook)
##   the CA ──▶ web   fetches the answer, checks it, says "valid"
##   you ──▶ the CA   a certificate request for a fresh key
##   the CA ──▶ you   the certificate chain
##   you              take the answer away again                         (the `remove` hook)
##
## Nothing here touches a disk: you give the hooks, and you save the two texts.
## Try it against the CA's test server first (it issues certificates nobody trusts,
## and has much higher rate limits):
##
##   nim r examples/acme_get_certificate.nim

import std/os
import bifrost_exchange_protocols/protocols/tls13/trust_roots
import bifrost_exchange_protocols/protocols/acme

const
  testServer = "https://acme-staging-v02.api.letsencrypt.org/directory"
  webroot = "/var/www/acme"
    ## The folder your web server serves; Torii serves <webroot>/.well-known/acme-challenge/.

proc place(token, keyAuthorization: string): tuple[ok: bool, err: string] =
  ## The CA will fetch this file. `token` is checked (letters, digits, - and _
  ## only) before it gets here, so it is safe as a file name.
  var
    dir: string = webroot / ".well-known" / "acme-challenge"
  createDir(dir)
  writeFile(dir / token, keyAuthorization)
  result = (true, "")

proc remove(token: string) =
  ## Called once the CA is done, whatever the outcome.
  removeFile(webroot / ".well-known" / "acme-challenge" / token)

var
  cfg: AcmeConfig = defaultAcmeConfig(testServer, @["mailto:you@example.org"])
  roots: TrustRoots = loadRootsFile("")        # this machine's trusted CAs
  key: AcmeAccountKey = newAccountKey()        # keep it: the CA knows you by it
  got: AcmeResult = AcmeResult()

cfg.agreeTerms = true                          # you accept the CA's terms of service
doAssert roots.ok, roots.err
got = obtainCertificate(cfg, key, @["example.org", "www.example.org"],
  AcmeHooks(place: place, remove: remove), httpsSender(roots.roots))
for line in got.log:
  echo line
if got.ok:
  writeFile("fullchain.pem", got.chainPem)     # the certificate, then the CA's own
  writeFile("privkey.pem", got.keyPem)         # a NEW key for this certificate
  writeFile("account.pem", accountKeyToPem(key))
else:
  echo "no certificate: ", got.err
