## ---------------------------------------------------------------------
## TLS 1.3 Trust Roots <- the certificate authorities this machine trusts
## ---------------------------------------------------------------------
##
## A TLS client believes a server only when the server's certificate chain ends
## in a ROOT the client already holds. A machine keeps its roots in one text
## file of PEM blocks:
##
##   Linux, NixOS   /etc/ssl/certs/ca-certificates.crt  (or ca-bundle.crt)
##   $SSL_CERT_FILE overrides the place, for a service with its own bundle
##   Windows 11     no such file: the caller names one (for example Mozilla's)
##
## `loadRootsFromPem` turns that text into the DER list `Tls13ClientConfig.
## trustedRootsDer` takes. A root that Tyr cannot use (a P-521 key, a bad
## encoding) is SKIPPED and counted, not fatal: one odd root must not make every
## secure connection impossible. The file is read with a size cap.

import std/[os, strutils]
import tyr/certs/[chain, x509]
import ../types
import runePragmas

const
  maxRootsFileBytes* = 4_194_304
    ## Largest bundle read: the real ones are about 220 KB.
  pemBegin = "-----BEGIN CERTIFICATE-----"
  pemEnd = "-----END CERTIFICATE-----"
  commonRootFiles = [
    "/etc/ssl/certs/ca-certificates.crt",
    "/etc/ssl/certs/ca-bundle.crt",
    "/etc/pki/tls/certs/ca-bundle.crt",
    "/etc/ssl/cert.pem"]

type
  TrustRoots* {.role: truthState.} = object
    ## What a bundle gave.
    ok*: bool
    roots*: seq[ByteSeq]
      ## DER of every usable root (self-issued CA).
    skipped*: int
      ## Blocks that were not usable roots.
    err*: string

proc systemRootsFile*(): string {.role: dataFetcher.} =
  ## -> the bundle of this machine ($SSL_CERT_FILE, else the first usual place
  ## that exists), "" when there is none (Windows).
  result = getEnv("SSL_CERT_FILE", "")
  if result.len > 0 and fileExists(result):
    return
  result = ""
  for f in commonRootFiles:
    if fileExists(f):
      return f

proc derOfBlock(b: string): ByteSeq {.role: parser.} =
  ## b: the base64 text between a BEGIN and an END line -> its bytes, empty
  ## when the text is not base64.
  var
    t: string = ""
    bits: int = 0
    acc: int = 0
  result = @[]
  for ch in b:
    if ch notin {' ', '\t', '\r', '\n'}:
      t.add(ch)
  for ch in t:
    if ch == '=':
      break
    if ch in {'A' .. 'Z'}: acc = (acc shl 6) or (ord(ch) - ord('A'))
    elif ch in {'a' .. 'z'}: acc = (acc shl 6) or (ord(ch) - ord('a') + 26)
    elif ch in {'0' .. '9'}: acc = (acc shl 6) or (ord(ch) - ord('0') + 52)
    elif ch == '+': acc = (acc shl 6) or 62
    elif ch == '/': acc = (acc shl 6) or 63
    else: return @[]
    bits = bits + 6
    if bits >= 8:
      bits = bits - 8
      result.add(byte((acc shr bits) and 0xFF))
      acc = acc and ((1 shl bits) - 1)

proc usableRoot(der: ByteSeq): bool {.role: parser.} =
  ## der: one certificate -> true when it parses and Tyr accepts it as a trust
  ## anchor (a self-issued CA that may sign certificates).
  var
    r: X509ReadResult = parseX509CertificateDer(der)
    t: TrustStore = initTrustStore()
  result = r.ok and addTrustedRoot(t, r.certificate).len == 0

proc loadRootsFromPem*(text: string): TrustRoots {.role: parser.} =
  ## text: a bundle of PEM certificates -> every usable root, and how many
  ## blocks were not.
  var
    at: int = 0
    b: int = 0
    e: int = 0
    der: ByteSeq = @[]
  result = TrustRoots(ok: false, roots: @[], skipped: 0, err: "")
  while true:
    b = text.find(pemBegin, at)
    if b < 0:
      break
    e = text.find(pemEnd, b)
    if e < 0:
      result.skipped = result.skipped + 1
      break
    der = derOfBlock(text[b + pemBegin.len ..< e])
    if der.len > 0 and usableRoot(der):
      result.roots.add(der)
    else:
      result.skipped = result.skipped + 1
    at = e + pemEnd.len
  result.ok = result.roots.len > 0
  if not result.ok:
    result.err = "the bundle holds no usable root certificate"

proc loadRootsFile*(path: string): TrustRoots {.role: dataFetcher.} =
  ## path: a bundle file ("" = this machine's) -> its roots, or why not.
  var
    p: string = (if path.len > 0: path else: systemRootsFile())
  if p.len == 0:
    return TrustRoots(ok: false, roots: @[], skipped: 0, err:
      "this machine has no certificate bundle; name one (acme.caFile)")
  try:
    if getFileSize(p) > maxRootsFileBytes:
      return TrustRoots(ok: false, roots: @[], skipped: 0, err:
        p & " is larger than " & $maxRootsFileBytes & " bytes")
    result = loadRootsFromPem(readFile(p))
  except CatchableError as ex:
    result = TrustRoots(ok: false, roots: @[], skipped: 0, err:
      "cannot read " & p & ": " & ex.msg)
