## -------------------------------------------------------------------------
## OpenSSL, the few calls the comparison needs <- libssl 3.5 or newer
## -------------------------------------------------------------------------
##
##   newTlsSide(server, groups, sigs, cipher, folder)  -> one side's settings
##   openTls(side, socket)                             -> the full TLS 1.3 handshake
##   tlsSend / tlsRecv / closeTls
##
## Used by the benchmark only: nothing below src/ links OpenSSL without -d:ssl.
## Both sides show a certificate and check the other's, tickets are off, so every
## connection is a whole handshake and nothing is resumed.

import std/[net, os, osproc, strutils]

import runePragmas

const
  tlsLib {.strdefine.} = "libssl.so.3"
  cryptoLib {.strdefine.} = "libcrypto.so.3"
  filePem = 1.cint
  verifyBoth = 3.cint
    ## Check the peer, and refuse one without a certificate.
  ctrlSetMin = 123.cint
  ctrlGroups = 92.cint
  ctrlSigs = 98.cint
  ctrlMode = 33.cint
  modeNoAutoChain = 8.clong
    ## Send our certificate only, not the authority's as well.
  tls13 = 0x0304.clong

type
  TlsCtx = distinct pointer
  TlsConn* = distinct pointer

  TlsSide* {.role: configurator.} = object
    ctx: TlsCtx
    server: bool

proc TLS_server_method(): pointer {.cdecl, dynlib: tlsLib, importc.}
proc TLS_client_method(): pointer {.cdecl, dynlib: tlsLib, importc.}
proc SSL_CTX_new(m: pointer): TlsCtx {.cdecl, dynlib: tlsLib, importc.}
proc SSL_CTX_ctrl(c: TlsCtx, cmd: cint, n: clong, p: pointer): clong {.cdecl,
  dynlib: tlsLib, importc.}
proc SSL_CTX_set_ciphersuites(c: TlsCtx, s: cstring): cint {.cdecl, dynlib: tlsLib,
  importc.}
proc SSL_CTX_set_num_tickets(c: TlsCtx, n: csize_t): cint {.cdecl, dynlib: tlsLib,
  importc.}
proc SSL_CTX_use_certificate_file(c: TlsCtx, f: cstring, kind: cint): cint {.cdecl,
  dynlib: tlsLib, importc.}
proc SSL_CTX_use_PrivateKey_file(c: TlsCtx, f: cstring, kind: cint): cint {.cdecl,
  dynlib: tlsLib, importc.}
proc SSL_CTX_load_verify_locations(c: TlsCtx, f, dir: cstring): cint {.cdecl,
  dynlib: tlsLib, importc.}
proc SSL_CTX_set_verify(c: TlsCtx, mode: cint, f: pointer) {.cdecl, dynlib: tlsLib,
  importc.}
proc SSL_new(c: TlsCtx): TlsConn {.cdecl, dynlib: tlsLib, importc.}
proc SSL_set_fd(s: TlsConn, fd: cint): cint {.cdecl, dynlib: tlsLib, importc.}
proc SSL_connect(s: TlsConn): cint {.cdecl, dynlib: tlsLib, importc.}
proc SSL_accept(s: TlsConn): cint {.cdecl, dynlib: tlsLib, importc.}
proc SSL_write(s: TlsConn, p: pointer, n: cint): cint {.cdecl, dynlib: tlsLib, importc.}
proc SSL_read(s: TlsConn, p: pointer, n: cint): cint {.cdecl, dynlib: tlsLib, importc.}
proc SSL_free(s: TlsConn) {.cdecl, dynlib: tlsLib, importc.}
proc ERR_get_error(): culong {.cdecl, dynlib: cryptoLib, importc.}
proc ERR_error_string(e: culong, buf: cstring): cstring {.cdecl, dynlib: cryptoLib,
  importc.}
proc OpenSSL_version(t: cint): cstring {.cdecl, dynlib: cryptoLib, importc.}

proc tlsVersion*(): string {.role: parser.} =
  result = $OpenSSL_version(0)

proc must(ok: bool, what: string) {.role: sanitizer.} =
  if not ok:
    raise newException(IOError, what & ": " & $ERR_error_string(ERR_get_error(), nil))

proc runTool(args: string) {.role: actor.} =
  ## The program `openssl`, for keys and certificates; made before anything is timed.
  var got: tuple[output: string, exitCode: int] = execCmdEx("openssl " & args)
  must(got.exitCode == 0, "openssl " & args & "\n" & got.output)

proc makeCertificates*(dir, algorithm: string) {.role: orchestrator.} =
  ## dir: gets an authority and, signed by it, one certificate for each side.
  ## algorithm: "ED25519", "ML-DSA-65", … for all three.
  var ca: string = " -CA " & quoteShell(dir / "ca.pem") & " -CAkey " &
    quoteShell(dir / "ca.key")
  createDir(dir)
  if fileExists(dir / "client.pem"):
    return
  for who in ["ca", "server", "client"]:
    runTool("genpkey -algorithm " & algorithm & " -out " & quoteShell(dir / who & ".key"))
    runTool("req -x509 -new -days 30 -subj /CN=" & who & " -key " &
      quoteShell(dir / who & ".key") & " -out " & quoteShell(dir / who & ".pem") &
      (if who == "ca": "" else: ca & " -addext basicConstraints=critical,CA:FALSE"))

proc newTlsSide*(server: bool, groups, sigs, cipher, dir: string): TlsSide {.
    role: truthBuilder.} =
  ## groups/sigs/cipher: OpenSSL's names, exactly one choice each. dir: makeCertificates.
  var
    who: string = (if server: "server" else: "client")
    c: TlsCtx = SSL_CTX_new(if server: TLS_server_method() else: TLS_client_method())
  must(SSL_CTX_ctrl(c, ctrlSetMin, tls13, nil) == 1, "TLS 1.3 only")
  must(SSL_CTX_ctrl(c, ctrlGroups, 0, groups.cstring) == 1, "groups " & groups)
  must(SSL_CTX_ctrl(c, ctrlSigs, 0, sigs.cstring) == 1, "signatures " & sigs)
  must(SSL_CTX_set_ciphersuites(c, cipher.cstring) == 1, "cipher " & cipher)
  discard SSL_CTX_ctrl(c, ctrlMode, modeNoAutoChain, nil)
  must(SSL_CTX_set_num_tickets(c, 0) == 1, "no tickets")
  must(SSL_CTX_use_certificate_file(c, cstring(dir / who & ".pem"), filePem) == 1, "cert")
  must(SSL_CTX_use_PrivateKey_file(c, cstring(dir / who & ".key"), filePem) == 1, "key")
  must(SSL_CTX_load_verify_locations(c, cstring(dir / "ca.pem"), nil) == 1, "authority")
  SSL_CTX_set_verify(c, verifyBoth, nil)
  result = TlsSide(ctx: c, server: server)

proc openTls*(t: TlsSide, sock: Socket): TlsConn {.role: orchestrator.} =
  ## The whole handshake; both certificates are checked in it.
  result = SSL_new(t.ctx)
  must(SSL_set_fd(result, sock.getFd().cint) == 1, "socket")
  if t.server:
    must(SSL_accept(result) == 1, "accept")
  else:
    must(SSL_connect(result) == 1, "connect")

proc tlsSend*(s: TlsConn, A: openArray[byte]) {.role: dataWriter, inline.} =
  must(SSL_write(s, unsafeAddr A[0], A.len.cint) == A.len, "write")

proc tlsRecv*(s: TlsConn, A: var openArray[byte], n: int): int {.role: dataFetcher,
    inline.} =
  ## At least n bytes, fewer when the other side has closed.
  var got: cint = 1
  while result < n and got > 0:
    got = SSL_read(s, addr A[result], cint(A.len - result))
    if got > 0:
      result = result + got

proc closeTls*(s: TlsConn) {.role: actor.} =
  SSL_free(s)
