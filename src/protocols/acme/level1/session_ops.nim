## ---------------------------------------------------------------------
## ACME session <- the directory, the nonce, the signed request, the account
## ---------------------------------------------------------------------
##
## One session is one run of talking to one CA:
##
##   GET  directory ───────▶ where newNonce, newAccount, newOrder are
##   GET  newNonce  ───────▶ a nonce: a one-use number the CA invented. Every signed
##                           request carries one; every reply carries the next.
##   POST newAccount ──────▶ "this key is mine" (the first request names the key
##                           itself; all later ones name the account's address, the kid)
##
## A request the CA answers "badNonce" (it forgot the number; normal now and then) is
## sent again with the fresh nonce from that very answer, at most three times.
## Every address the CA names must be on the directory's own host (reply_ops).

import std/[os, strutils]
import ../../http/level0/https_url_ops
import ../../http/level1/client_response
import ../../http/level2/https_client
import ../level0/[account_key_ops, jose_ops, reply_ops]
import ../types
import runePragmas
import protocols/containers/answer

const
  acmeNonceMaxBytes = 256
  acmeTries = 3

type
  AcmeStep* = tuple[ok: bool, err: string]
    ## ok / err, never "" for success.

  AcmeReply* {.role: preparedData.} = object
    ok*: bool
      ## The exchange worked AND the status is 2xx.
    status*: int
    headers*: seq[HttpHeaderPair]
    body*: string
    err*: string

  AcmeSession* {.role: truthState, expectedCount: 1, lifeCycle: lcJob.} = object
    cfg*: AcmeConfig
    send*: AcmeSend
    key*: AcmeAccountKey
    origin*: HttpsUrl
    dir*: AcmeDirectory
    nonce*: string
    kid*: string
    log*: seq[string]

proc initAcmeSession*(cfg: AcmeConfig; key: AcmeAccountKey; send: AcmeSend): AcmeSession {.
    role: truthBuilder.} =
  ## cfg/key/send -> a session; the pauses are held to sane sizes.
  result = AcmeSession(cfg: cfg, send: send, key: key,
    origin: parseHttpsUrl(cfg.directoryUrl), nonce: "", kid: "", log: @[])
  result.cfg.pollMs = clamp(cfg.pollMs, 1, 60_000)
  result.cfg.maxPolls = clamp(cfg.maxPolls, 1, 1000)

proc isNonce(s: string): bool {.role: sanitizer.} =
  ## s -> true for 1 .. 256 bytes of the base64url alphabet.
  result = s.len > 0 and s.len <= acmeNonceMaxBytes and
    s.allCharsInSet({'A' .. 'Z', 'a' .. 'z', '0' .. '9', '-', '_'})

proc noteNonce(S: var AcmeSession; H: openArray[HttpHeaderPair]) {.role: actor.} =
  ## S/H: the headers of a reply -> keep its Replay-Nonce for the next request.
  var
    v: string = replyHeader(H, "replay-nonce")
  if isNonce(v):
    S.nonce = v

proc toAcmeReply(R: HttpsReply): AcmeReply {.role: parser.} =
  ## R: what the transport gave back -> ok for 2xx, else a one-line reason.
  result = AcmeReply(ok: false, status: R.status, headers: R.headers, body: R.body, err: R.err)
  if not R.ok:
    return
  if R.status < 200 or R.status > 299:
    result.err = problemText(R.status, R.body)
    return
  result.ok = true

proc fetchDirectory*(S: var AcmeSession): AcmeStep {.role: orchestrator.} =
  ## S -> reads the CA's list of addresses into S.dir.
  var
    r: AcmeReply = AcmeReply()
  if not S.origin.ok:
    return (false, "directoryUrl: " & S.origin.err)
  r = toAcmeReply(S.send("GET", S.cfg.directoryUrl, @[], ""))
  if not r.ok:
    return (false, "directory: " & r.err)
  S.dir = parseDirectory(r.body, S.origin)
  if not S.dir.ok:
    return (false, S.dir.err)
  S.log.add("directory read from " & S.origin.host)
  result = (true, "")

proc freshNonce(S: var AcmeSession): AcmeStep {.role: dataFetcher.} =
  ## S -> asks the CA for a nonce (GET newNonce) and keeps it.
  var
    r: AcmeReply = toAcmeReply(S.send("GET", S.dir.newNonce, @[], ""))
  if not r.ok:
    return (false, "newNonce: " & r.err)
  S.noteNonce(r.headers)
  if S.nonce.len == 0:
    return (false, "newNonce: the CA sent no usable Replay-Nonce")
  result = (true, "")

proc protectedHeader(S: AcmeSession; url, nonce: string; useJwk: bool): string {.
    role: dataWriter.} =
  ## S/url/nonce/useJwk: the signed header: who signs (the key itself on the
  ## first request, the account address afterwards), the one-use number, and the
  ## address this request is for.
  result = "{\"alg\":\"ES256\"," & (if useJwk: "\"jwk\":" & jwkP256(S.key.pub)
    else: "\"kid\":" & jsonString(S.kid)) & ",\"nonce\":" & jsonString(nonce) &
    ",\"url\":" & jsonString(url) & "}"

proc signedPostOnce(S: var AcmeSession; url, payload, accept: string;
    useJwk: bool): AcmeReply {.role: orchestrator.} =
  ## One signed POST with the nonce at hand. An empty payload is a plain read.
  var
    step: AcmeStep = (true, "")
    jws: Answer[string] = default(Answer[string])
    h: seq[HttpHeaderPair] = @[("Content-Type", "application/jose+json")]
    nonce: string = ""
  if S.nonce.len == 0:
    step = S.freshNonce()
  if not step.ok:
    return AcmeReply(ok: false, err: step.err)
  nonce = S.nonce
  S.nonce = ""                                  # a nonce is used once
  jws = jwsFlattened(S.protectedHeader(url, nonce, useJwk), payload, S.key.d)
  if not jws.ok:
    return AcmeReply(ok: false, err: "signing: " & jws.err)
  if accept.len > 0:
    h.add(("Accept", accept))
  result = toAcmeReply(S.send("POST", url, h, jws.value))
  S.noteNonce(result.headers)

proc signedPost*(S: var AcmeSession; url, payload: string; accept: string = "";
    useJwk: bool = false): AcmeReply {.role: orchestrator.} =
  ## S/url/payload/accept/useJwk: sign `payload` (JSON text, or "" to just read)
  ## and POST it to `url`. `accept` is an Accept header, if the CA needs one.
  ## A badNonce answer is repeated with the nonce from that answer.
  var
    i: int = 0
  result = AcmeReply()
  while i < acmeTries:
    result = S.signedPostOnce(url, payload, accept, useJwk)
    if result.ok or problemType(result.body) != "urn:ietf:params:acme:error:badNonce":
      return
    S.log.add("the CA forgot the nonce (badNonce); asking again")
    i = i + 1

proc registerAccount*(S: var AcmeSession): AcmeStep {.role: orchestrator.} =
  ## S -> tells the CA our key; the reply's Location is the account's address
  ## (the kid) every later request is signed under. Asked again with the same key
  ## the CA answers with the same account (200 instead of 201).
  var
    payload: string = "{\"termsOfServiceAgreed\":" & (if S.cfg.agreeTerms: "true" else: "false")
    r: AcmeReply = AcmeReply()
    loc: string = ""
  if S.cfg.contacts.len > 0:
    payload.add(",\"contact\":[")
    for i, c in S.cfg.contacts:
      payload.add((if i > 0: "," else: "") & jsonString(c))
    payload.add("]")
  payload.add("}")
  r = S.signedPost(S.dir.newAccount, payload, useJwk = true)
  if not r.ok:
    return (false, "account: " & r.err)
  loc = replyHeader(r.headers, "location")
  if not acceptUrl(loc, S.origin):
    return (false, "account: the CA's Location is missing or not on its own host")
  S.kid = loc
  S.log.add("account " & (if r.status == 201: "created" else: "found") & ": " & loc)
  result = (true, "")

proc pauseMs*(ms: int) {.role: helper.} =
  ## ms: wait that long (the one place the client sleeps).
  sleep(ms)
