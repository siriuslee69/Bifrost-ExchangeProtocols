## ---------------------------------------------------------------------
## ACME replies <- the CA's JSON, read once into values that are safe to use
## ---------------------------------------------------------------------
##
## Everything the CA sends is a stranger's text. Before a word of it is used:
##
##   the JSON is at most 1 MiB and nested at most 12 deep   (a 100 000-deep `[[[[`
##                                                           would end the program)
##   it must be an object, and the fields we need must be the right kind
##   every ADDRESS in it must be https on the SAME host and port as the directory
##                                                          (else a CA could send us to
##                                                           a machine behind our firewall)
##   a challenge token must be letters, digits, `-` `_`     (it becomes a file name)
##   text that will be printed has its control bytes replaced
##
## A reply that fails any of these gives `ok = false` and a reason; nothing raises.
##
##   directory   {"newNonce": url, "newAccount": url, "newOrder": url, ...}
##   order       {"status", "authorizations": [url], "finalize": url, "certificate": url}
##   authorization {"status", "identifier": {"type":"dns","value":name},
##                  "challenges": [{"type","url","token","status"}]}
##   problem     {"type": "urn:ietf:params:acme:error:...", "detail": text}

import std/[json, strutils]
import ../../http/level0/https_url_ops
import ../../http/level1/client_response
import runePragmas

const
  acmeJsonMaxBytes* = 1_048_576
  acmeJsonMaxDepth = 12
  acmeMaxAuthorizations* = 100
  acmeTokenMaxBytes* = 255

type
  JsonScan {.role: truthState.} = object
    depth: int
    deepest: int
    inString: bool
    escaped: bool

  AcmeDirectory* {.role: preparedData.} = object
    ok*: bool
    newNonce*: string
    newAccount*: string
    newOrder*: string
    err*: string

  AcmeOrder* {.role: preparedData.} = object
    ok*: bool
    status*: string
    authorizations*: seq[string]
    finalize*: string
    certificate*: string
      ## "" until the order is valid.
    err*: string

  AcmeChallenge* {.role: preparedData.} = object
    kind*: string
    url*: string
    token*: string
    status*: string

  AcmeAuthorization* {.role: preparedData.} = object
    ok*: bool
    status*: string
    identifier*: string
    challenges*: seq[AcmeChallenge]
    err*: string

proc scanStep(S: var JsonScan; c: char) {.role: helper, inline.} =
  ## S/c: one more byte of the text; S counts how deep the brackets go.
  if S.escaped:
    S.escaped = false
    return
  if S.inString:
    S.escaped = c == '\\'
    S.inString = c != '"'
    return
  case c
  of '"':
    S.inString = true
  of '[', '{':
    S.depth = S.depth + 1
    S.deepest = max(S.deepest, S.depth)
  of ']', '}':
    S.depth = S.depth - 1
  else:
    discard

proc jsonDepth(s: string): int {.role: parser.} =
  ## s -> the deepest bracket nesting in the text, strings skipped.
  var
    S: JsonScan = JsonScan()
  for c in s:
    S.scanStep(c)
  result = S.deepest

proc cleanText*(s: string; maxLen: int = 300): string {.role: sanitizer.} =
  ## s/maxLen: text from the CA that may be printed -> cut to maxLen bytes, every
  ## byte below space or above ~ replaced by `?`.
  for c in s:
    if result.len >= maxLen:
      result.add("...")
      return
    result.add(if c >= ' ' and c <= '~': c else: '?')

proc parseJsonObject*(s: string): tuple[ok: bool, node: JsonNode, err: string] {.
    role: parser.} =
  ## s: a reply body -> its JSON object, or why it is not one we read.
  result = (false, nil, "")
  if s.len > acmeJsonMaxBytes:
    result.err = "the reply is longer than " & $acmeJsonMaxBytes & " bytes"
    return
  if jsonDepth(s) > acmeJsonMaxDepth:
    result.err = "the reply is nested deeper than " & $acmeJsonMaxDepth
    return
  try:
    result.node = parseJson(s)
  except CatchableError:
    result.err = "the reply is not JSON"
    return
  if result.node.kind != JObject:
    result.err = "the reply is not a JSON object"
    return
  result.ok = true

proc textOf(N: JsonNode; key: string): string {.role: parser.} =
  ## N/key -> the string at `key`, "" when it is missing or not a string.
  if N.kind == JObject and N.hasKey(key) and N[key].kind == JString:
    result = N[key].getStr()

proc acceptUrl*(u: string; origin: HttpsUrl): bool {.role: sanitizer.} =
  ## u/origin: an address the CA sent, and the directory's own -> true only for
  ## https on the same host and port.
  result = sameOrigin(parseHttpsUrl(u), origin)

proc isChallengeToken*(t: string): bool {.role: sanitizer.} =
  ## t -> true for 1 .. 255 bytes of letters, digits, `-` and `_`.
  result = t.len > 0 and t.len <= acmeTokenMaxBytes and
    t.allCharsInSet({'A' .. 'Z', 'a' .. 'z', '0' .. '9', '-', '_'})

proc parseDirectory*(body: string; origin: HttpsUrl): AcmeDirectory {.role: parser.} =
  ## body/origin: the reply to GET <directory> and the directory's own address.
  var
    j: tuple[ok: bool, node: JsonNode, err: string] = parseJsonObject(body)
  result = AcmeDirectory(ok: false)
  if not j.ok:
    result.err = "directory: " & j.err
    return
  result.newNonce = textOf(j.node, "newNonce")
  result.newAccount = textOf(j.node, "newAccount")
  result.newOrder = textOf(j.node, "newOrder")
  if not (acceptUrl(result.newNonce, origin) and acceptUrl(result.newAccount, origin) and
      acceptUrl(result.newOrder, origin)):
    result.err = "directory: newNonce, newAccount and newOrder must be https addresses " &
      "on the directory's own host"
    return
  result.ok = true

proc urlList(N: JsonNode; key: string; origin: HttpsUrl; into: var seq[string]): bool {.
    role: parser.} =
  ## N/key/origin/into: the array at `key` -> its addresses, all checked. False
  ## when it is missing, too long, or holds a foreign or non-string address.
  var
    A: JsonNode = nil
  if N.kind != JObject or not N.hasKey(key):
    return false
  A = N[key]
  if A.kind != JArray or A.len > acmeMaxAuthorizations:
    return false
  for e in A:
    if e.kind != JString or not acceptUrl(e.getStr(), origin):
      return false
    into.add(e.getStr())
  result = true

proc parseOrder*(body: string; origin: HttpsUrl): AcmeOrder {.role: parser.} =
  ## body/origin: the reply about an order and the directory's own address.
  var
    j: tuple[ok: bool, node: JsonNode, err: string] = parseJsonObject(body)
  result = AcmeOrder(ok: false)
  if not j.ok:
    result.err = "order: " & j.err
    return
  result.status = textOf(j.node, "status")
  result.finalize = textOf(j.node, "finalize")
  result.certificate = textOf(j.node, "certificate")
  if result.status.len == 0 or not acceptUrl(result.finalize, origin):
    result.err = "order: no status, or no finalize address on the directory's host"
    return
  if result.certificate.len > 0 and not acceptUrl(result.certificate, origin):
    result.err = "order: the certificate address is not on the directory's host"
    return
  if j.node.hasKey("authorizations") and not urlList(j.node, "authorizations",
      origin, result.authorizations):
    result.err = "order: the authorizations are not a list of addresses on the directory's host"
    return
  result.ok = true

proc challengeOf(N: JsonNode): AcmeChallenge {.role: parser.} =
  ## N: one element of "challenges" -> its four fields ("" for what is missing).
  result = AcmeChallenge(kind: textOf(N, "type"), url: textOf(N, "url"),
    token: textOf(N, "token"), status: textOf(N, "status"))

proc parseAuthorization*(body: string; origin: HttpsUrl): AcmeAuthorization {.
    role: parser.} =
  ## body/origin: the reply about one authorization. The http-01 challenge, when
  ## there is one, must have an address on the directory's host and a plain token.
  var
    j: tuple[ok: bool, node: JsonNode, err: string] = parseJsonObject(body)
    id: JsonNode = nil
    c: AcmeChallenge = AcmeChallenge()
  result = AcmeAuthorization(ok: false)
  if not j.ok:
    result.err = "authorization: " & j.err
    return
  result.status = textOf(j.node, "status")
  id = (if j.node.hasKey("identifier"): j.node["identifier"] else: newJNull())
  result.identifier = textOf(id, "value")
  if result.status.len == 0 or result.identifier.len == 0 or textOf(id, "type") != "dns":
    result.err = "authorization: no status, or the identifier is not a dns name"
    return
  if j.node.hasKey("challenges") and j.node["challenges"].kind == JArray:
    for e in j.node["challenges"]:
      c = challengeOf(e)
      result.challenges.add(c)
      if c.kind == "http-01" and not (acceptUrl(c.url, origin) and isChallengeToken(c.token)):
        result.err = "authorization: the http-01 challenge has a foreign address or a token with odd bytes"
        return
  result.ok = true

proc problemType*(body: string): string {.role: parser.} =
  ## body: an error reply -> its "type" (urn:ietf:params:acme:error:...), "" if none.
  var
    j: tuple[ok: bool, node: JsonNode, err: string] = parseJsonObject(body)
  if j.ok:
    result = cleanText(textOf(j.node, "type"), 120)

proc problemText*(status: int; body: string): string {.role: parser.} =
  ## status/body: an error reply -> one printable line saying what the CA said.
  var
    j: tuple[ok: bool, node: JsonNode, err: string] = parseJsonObject(body)
  result = "the CA answered " & $status
  if j.ok:
    result.add(" (" & cleanText(textOf(j.node, "type"), 120) & "): " &
      cleanText(textOf(j.node, "detail"), 300))
  elif body.len > 0:
    result.add(": " & cleanText(body, 120))

proc replyHeader*(H: openArray[HttpHeaderPair]; name: string): string {.role: parser.} =
  ## H/name: the headers of a reply and a lower case header name -> its value, "" if absent.
  for h in H:
    if h.name == name:
      return h.value

proc waitMs*(H: openArray[HttpHeaderPair]; pollMs: int): int {.role: parser.} =
  ## H/pollMs: the reply's headers and our own pause -> how long to wait: the CA's
  ## Retry-After (seconds, 1 .. 3600) when it asks for more than pollMs, at most
  ## 30 s; otherwise pollMs.
  var
    v: string = replyHeader(H, "retry-after")
    secs: int = 0
  result = pollMs
  if v.len == 0 or v.len > 4 or not v.allCharsInSet({'0' .. '9'}):
    return
  secs = parseInt(v)
  if secs >= 1 and secs <= 3600:
    result = clamp(secs * 1000, pollMs, max(pollMs, 30_000))

proc statusOf*(body: string): string {.role: parser.} =
  ## body: an order or authorization reply -> its "status", "" when unreadable.
  var
    j: tuple[ok: bool, node: JsonNode, err: string] = parseJsonObject(body)
  if j.ok:
    result = cleanText(textOf(j.node, "status"), 40)

proc failureDetail*(body: string): string {.role: parser.} =
  ## body: an order or authorization that went wrong -> what the CA says went
  ## wrong, from the first challenge that carries an "error", else from the
  ## object's own; "" when it says nothing.
  var
    j: tuple[ok: bool, node: JsonNode, err: string] = parseJsonObject(body)
    e: JsonNode = nil
  if not j.ok:
    return
  if j.node.hasKey("challenges") and j.node["challenges"].kind == JArray:
    for c in j.node["challenges"]:
      if c.kind == JObject and c.hasKey("error"):
        e = c["error"]
        break
  if e.isNil and j.node.hasKey("error"):
    e = j.node["error"]
  if not e.isNil:
    result = cleanText(textOf(e, "type"), 120) & ": " & cleanText(textOf(e, "detail"), 300)
