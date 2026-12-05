## ---------------------------------------------------------------------
## ACME order <- from "I own these names" to a certificate chain and its key
## ---------------------------------------------------------------------
##
##   ┌─────────────┐  1 directory, nonce, account        (session_ops)
##   │  our side   │  2 newOrder: the names ─────────────────▶ the CA
##   │             │  3 per name: the CA names a token       ◀─────
##   │ `place` ────┼─▶ 4 we make  <token>.<our key's print>  readable on port 80
##   │             │  5 "ready, look" ───────────────────────▶ the CA fetches it
##   │             │                                          ◀── valid
##   │ `remove` ───┼─▶ 6 we take the answer away again
##   │             │  7 poll the order until "ready"
##   │             │  8 finalize: a certificate request for a NEW key ─▶
##   │             │  9 poll until "valid", then download the chain  ◀──
##   └─────────────┘ 10 check: the chain and the new key load in a TLS server
##
## The order never leaves a token behind (`remove` runs for every `place`, also when
## the CA says invalid or a request fails), never waits without a count, and
## returns text only: the caller saves it (README: where the two files go).

import std/strutils
import tyr/certs/[csr, ec_private_key]
import tyr/helpers/bigint
import ../../tls13/[server_config_pem, server_session]
import ../level0/[jose_ops, reply_ops]
import ../level1/session_ops
import ../types
import runePragmas

const
  acmeNameLimit = 100
  acmeChainMaxBytes = 262_144

type
  Polled {.role: preparedData.} = object
    ok: bool
    body: string
    err: string

proc namesProblem(names: seq[string]): string {.role: sanitizer.} =
  ## names -> "" when they may be ordered, else why not: 1 .. 100 plain lower
  ## case host names, none twice (a wildcard needs the DNS challenge; not here).
  var
    i: int = 0
  if names.len == 0 or names.len > acmeNameLimit:
    return "an order needs 1 to " & $acmeNameLimit & " names"
  for n in names:
    if not isCsrName(n):
      return "'" & cleanText(n, 80) & "' is not a plain lower case host name"
    i = i + 1
    if n in names[i .. ^1]:
      return "'" & n & "' is named twice"

proc orderPayload(names: seq[string]): string {.role: dataWriter.} =
  ## names -> {"identifiers":[{"type":"dns","value":name}, ...]}
  result = "{\"identifiers\":["
  for i, n in names:
    result.add((if i > 0: "," else: "") & "{\"type\":\"dns\",\"value\":" & jsonString(n) & "}")
  result.add("]}")

proc pollStatus(S: var AcmeSession; url: string; done, failed: openArray[string]): Polled {.
    role: orchestrator.} =
  ## S/url/done/failed: look at `url` (an order or an authorization) until its
  ## status is one of `done` (ok, with the reply), one of `failed` (not ok, with
  ## what the CA says), or `maxPolls` looks have passed.
  var
    r: AcmeReply = AcmeReply()
    st: string = ""
    i: int = 0
  result = Polled(ok: false, body: "", err: "")
  while i < S.cfg.maxPolls:
    r = S.signedPost(url, "")
    if not r.ok:
      result.err = r.err
      return
    st = statusOf(r.body)
    if st in done:
      return Polled(ok: true, body: r.body, err: "")
    if st in failed:
      result.err = "the CA says '" & st & "': " & failureDetail(r.body)
      return
    pauseMs(waitMs(r.headers, S.cfg.pollMs))
    i = i + 1
  result.err = "the CA has not finished after " & $S.cfg.maxPolls & " looks"

proc callPlace(H: AcmeHooks; token, keyAuth: string): AcmeStep {.role: actor.} =
  ## H/token/keyAuth: run the caller's `place`; whatever it raises is its error.
  if H.place.isNil:
    return (false, "no `place` hook: nothing can answer the CA's challenge")
  try:
    result = H.place(token, keyAuth)
  except CatchableError as e:
    result = (false, "place hook: " & cleanText(e.msg, 200))

proc callRemove(H: AcmeHooks; token: string) {.role: actor.} =
  ## H/token: run the caller's `remove`; its failure is not the CA's problem.
  if H.remove.isNil:
    return
  try:
    H.remove(token)
  except CatchableError:
    discard

proc challengeOf(A: AcmeAuthorization): AcmeChallenge {.role: parser.} =
  ## A -> its http-01 challenge, or one with an empty kind when it offers none.
  for c in A.challenges:
    if c.kind == "http-01":
      return c

proc answerChallenge(S: var AcmeSession; a: AcmeAuthorization; authUrl: string;
    H: AcmeHooks): AcmeStep {.role: orchestrator.} =
  ## S/a/authUrl/H: place the answer for a's http-01 challenge, tell the CA to
  ## look, wait for "valid", take the answer away.
  var
    ch: AcmeChallenge = challengeOf(a)
    put: AcmeStep = (true, "")
    r: AcmeReply = AcmeReply()
    w: Polled = Polled()
  if ch.kind.len == 0:
    return (false, "the CA offers no http-01 challenge for " & cleanText(a.identifier, 80))
  put = H.callPlace(ch.token, keyAuthorization(ch.token, S.key.pub))
  if not put.ok:
    return put
  r = S.signedPost(ch.url, "{}")
  if r.ok:
    w = S.pollStatus(authUrl, ["valid"], ["invalid", "deactivated", "expired", "revoked"])
  H.callRemove(ch.token)
  if not r.ok:
    return (false, "challenge for " & a.identifier & ": " & r.err)
  if not w.ok:
    return (false, a.identifier & ": " & w.err)
  S.log.add("name proven: " & a.identifier)
  result = (true, "")

proc proveName(S: var AcmeSession; authUrl: string; names: seq[string];
    H: AcmeHooks): AcmeStep {.role: orchestrator.} =
  ## S/authUrl/names/H: one authorization of the order. Already valid: done. Pending:
  ## answer its challenge. Anything else, or a name we did not order: an error.
  var
    r: AcmeReply = S.signedPost(authUrl, "")
    a: AcmeAuthorization = AcmeAuthorization()
  if not r.ok:
    return (false, "authorization: " & r.err)
  a = parseAuthorization(r.body, S.origin)
  if not a.ok:
    return (false, a.err)
  if a.identifier notin names:
    return (false, "the CA asks about '" & cleanText(a.identifier, 80) & "', which was not ordered")
  if a.status == "valid":
    S.log.add("name already proven: " & a.identifier)
    return (true, "")
  if a.status != "pending":
    return (false, a.identifier & ": the authorization is '" & cleanText(a.status, 40) & "'")
  result = S.answerChallenge(a, authUrl, H)

proc newOrder(S: var AcmeSession; names: seq[string]): tuple[ok: bool, url: string,
    order: AcmeOrder, err: string] {.role: orchestrator.} =
  ## S/names: ask for a certificate for `names` -> the order and its address.
  var
    r: AcmeReply = S.signedPost(S.dir.newOrder, orderPayload(names))
  result = (false, "", AcmeOrder(), "")
  if not r.ok:
    result.err = "newOrder: " & r.err
    return
  result.url = replyHeader(r.headers, "location")
  result.order = parseOrder(r.body, S.origin)
  if not result.order.ok:
    result.err = result.order.err
    return
  if not acceptUrl(result.url, S.origin):
    result.err = "newOrder: the CA's Location is missing or not on its own host"
    return
  S.log.add("order placed for " & names.join(", "))
  result.ok = true

proc finalize(S: var AcmeSession; order: AcmeOrder; orderUrl: string;
    names: seq[string]; keyD: BigInt): tuple[ok: bool, certUrl: string, err: string] {.
    role: orchestrator.} =
  ## S/order/orderUrl/names/keyD: send the certificate request for the new key,
  ## wait for the CA to sign, -> the address of the certificate.
  var
    q: CsrResult = buildCsrP256(names, keyD)
    r: AcmeReply = AcmeReply()
    w: Polled = Polled()
    o: AcmeOrder = AcmeOrder()
  result = (false, "", "")
  if not q.ok:
    result.err = "request: " & q.err
    return
  r = S.signedPost(order.finalize, "{\"csr\":\"" & b64u(q.der) & "\"}")
  if not r.ok:
    result.err = "finalize: " & r.err
    return
  w = S.pollStatus(orderUrl, ["valid"], ["invalid"])
  if not w.ok:
    result.err = w.err
    return
  o = parseOrder(w.body, S.origin)
  if not o.ok or o.certificate.len == 0:
    result.err = "the order is valid but names no certificate"
    return
  result = (true, o.certificate, "")

proc downloadChain(S: var AcmeSession; certUrl: string): tuple[ok: bool, pem: string,
    err: string] {.role: dataFetcher.} =
  ## S/certUrl: the certificate chain as text, at most 256 KiB.
  var
    r: AcmeReply = S.signedPost(certUrl, "", "application/pem-certificate-chain")
  result = (false, "", "")
  if not r.ok:
    result.err = "certificate: " & r.err
    return
  if r.body.len > acmeChainMaxBytes or "-----BEGIN CERTIFICATE-----" notin r.body:
    result.err = "certificate: the reply is no certificate chain, or too long"
    return
  result = (true, r.body, "")

proc proveAll(S: var AcmeSession; order: AcmeOrder; names: seq[string];
    H: AcmeHooks): AcmeStep {.role: orchestrator.} =
  ## S/order/names/H: every authorization of the order, one after the other.
  result = (true, "")
  for url in order.authorizations:
    result = S.proveName(url, names, H)
    if not result.ok:
      return

proc failWith(S: AcmeSession; why: string): AcmeResult {.role: helper.} =
  ## S/why -> a failed result that carries the log so far.
  result = AcmeResult(ok: false, log: S.log, err: why)

proc obtainCertificate*(cfg: AcmeConfig; key: AcmeAccountKey; names: seq[string];
    hooks: AcmeHooks; send: AcmeSend): AcmeResult {.role: metaOrchestrator.} =
  ## cfg/key/names/hooks/send: the CA and our patience, the account key, the names
  ## to certify (lower case host names, no wildcard), the two things only the
  ## caller can do, and how a request travels (`httpsSender(roots)`) -> a chain and
  ## a new key as text, or why not, with a log of the steps either way.
  var
    S: AcmeSession = initAcmeSession(cfg, key, send)
    step: AcmeStep = (true, "")
    problem: string = namesProblem(names)
    o: tuple[ok: bool, url: string, order: AcmeOrder, err: string] = (false, "", AcmeOrder(), "")
    w: Polled = Polled()
    fin: tuple[ok: bool, certUrl: string, err: string] = (false, "", "")
    dl: tuple[ok: bool, pem: string, err: string] = (false, "", "")
    keyD: BigInt = p256RandomScalar()
    keyPem: string = encodeEcPrivateKeyPem(keyD)
    loaded: tuple[ok: bool, cfg: Tls13ServerConfig, err: string] = (false, Tls13ServerConfig(), "")
  if problem.len > 0:
    return S.failWith(problem)
  if send.isNil:
    return S.failWith("no way to send requests (`send` is nil): use httpsSender(roots)")
  step = S.fetchDirectory()
  if step.ok:
    step = S.registerAccount()
  if not step.ok:
    return S.failWith(step.err)
  o = S.newOrder(names)
  if not o.ok:
    return S.failWith(o.err)
  step = S.proveAll(o.order, names, hooks)
  if not step.ok:
    return S.failWith(step.err)
  w = S.pollStatus(o.url, ["ready"], ["invalid"])
  if not w.ok:
    return S.failWith(w.err)
  fin = S.finalize(o.order, o.url, names, keyD)
  if not fin.ok:
    return S.failWith(fin.err)
  dl = S.downloadChain(fin.certUrl)
  if not dl.ok:
    return S.failWith(dl.err)
  loaded = tls13ServerConfigFromPem(dl.pem, keyPem)
  if not loaded.ok:
    return S.failWith("the certificate and the new key do not load together: " & loaded.err)
  S.log.add("certificate received and checked: it loads with the new key")
  result = AcmeResult(ok: true, chainPem: dl.pem, keyPem: keyPem, log: S.log, err: "")
