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
## By default the example computes a challenge response locally. To request
## a staging certificate, serve /var/www/acme over HTTP for the names you
## control, review the CA's terms and run from a private working directory.
##
##   nim c -r examples/acme_get_certificate.nim --staging --agree-terms EMAIL DOMAIN [DOMAIN ...]

import std/[os, tempfiles]
import runePragmas
import protocols/tls13/trust_roots
import protocols/acme

const
  testServer = "https://acme-staging-v02.api.letsencrypt.org/directory"
  webroot = "/var/www/acme"
    ## The folder your web server serves; Torii serves <webroot>/.well-known/acme-challenge/.

proc place(token, keyAuthorization: string): tuple[ok: bool, err: string] {.
    role: dataWriter.} =
  ## The CA will fetch this file. `token` is checked (letters, digits, - and _
  ## only) before it gets here, so it is safe as a file name.
  var
    dir: string = webroot / ".well-known" / "acme-challenge"
  createDir(dir)
  writeFile(dir / token, keyAuthorization)
  result = (true, "")

proc remove(token: string) {.role: actor.} =
  ## Called once the CA is done, whatever the outcome.
  removeFile(webroot / ".well-known" / "acme-challenge" / token)

proc requestStaging(key: AcmeAccountKey, email: string, names: seq[string]) {.
    role: orchestrator.} =
  ## key/email/names: order from the staging CA with explicit consent.
  var
    cfg = defaultAcmeConfig(testServer, @["mailto:" & email])
    roots = loadRootsFile("")
    got = AcmeResult()
    output = ""
  if not roots.ok:
    quit(roots.err)
  cfg.agreeTerms = true
  got = obtainCertificate(cfg, key, names,
    AcmeHooks(place: place, remove: remove), httpsSender(roots.roots))
  for line in got.log:
    echo line
  if not got.ok:
    quit("no certificate: " & got.err)
  output = createTempDir("acme-", "", getCurrentDir())
  when defined(posix):
    setFilePermissions(output, {fpUserRead, fpUserWrite, fpUserExec})
  writeFile(output / "fullchain.pem", got.chainPem)
  writeFile(output / "privkey.pem", got.keyPem)
  writeFile(output / "account.pem", accountKeyToPem(key))
  echo "Saved staging certificate and keys in ", output

when isMainModule:
  var
    args = commandLineParams()
    key = newAccountKey()
  if args.len == 0:
    echo "Offline HTTP-01 response: ", keyAuthorization("example", key.pub)
  elif args.len >= 4 and args[0] == "--staging" and args[1] == "--agree-terms":
    requestStaging(key, args[2], args[3 .. ^1])
  else:
    quit("Usage: acme_get_certificate [--staging --agree-terms EMAIL DOMAIN ...]")
