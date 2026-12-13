## ---------------------------------------------------------------------
## HTTPS Client <- one HTTP request over Bifrost's own TLS 1.3, no OpenSSL
## ---------------------------------------------------------------------
##
##   httpsRequest("acme.example", 443, "POST", "/new-order", headers, body,
##                roots, now, 15_000)
##        |
##        v  tlsClientExchange: connect, handshake (the chain is checked against
##        |  `roots`, the name against the certificate), send, read to close
##        v  parseHttpClientResponse
##   status, headers, body
##
## The request says `Connection: close`, so the server ends the reply with its
## close_notify and nothing here has to guess where a reply ends. Use it for the
## few requests a certificate client makes; it is not a general browser.

import std/[strutils, times]
import ../../types
import ../../byte_codec
import ../../tls13/client_socket
import ../level1/client_response
import runePragmas
import protocols/containers/answer

type
  HttpsReply* {.role: truthState.} = object
    ok*: bool
      ## The exchange worked AND the reply could be read. A 404 is still ok;
      ## the caller reads `status`.
    status*: int
    headers*: seq[HttpHeaderPair]
    body*: string
    err*: string

proc cleanToken(s: string): bool {.role: sanitizer.} =
  ## s -> true when it holds no control byte, no space and no CR or LF: safe in
  ## a request line or a header name.
  result = s.len > 0
  for ch in s:
    if ch <= ' ' or ch == '\x7F':
      return false

proc cleanValue(s: string): bool {.role: sanitizer.} =
  ## s -> true when it holds no control byte (a header value may hold spaces).
  result = true
  for ch in s:
    if (ch < ' ' and ch != '\t') or ch == '\x7F':
      return false

proc requestProblem(host, meth, path: string; headers: seq[HttpHeaderPair]): string {.
    role: sanitizer.} =
  ## What is wrong with the request the caller asked for, "" when nothing: a
  ## stranger's text must never become a second request line.
  if not cleanToken(host) or '/' in host:
    return "the host name is not a plain name"
  if meth notin ["GET", "POST", "HEAD"]:
    return "the method must be GET, POST or HEAD"
  if not cleanToken(path) or path[0] != '/':
    return "the path must start with / and hold no space or control byte"
  for h in headers:
    if not cleanToken(h.name) or ':' in h.name or not cleanValue(h.value):
      return "a header name or value holds a control byte or a space in a name"

proc encodeRequest(host: string; port: int; meth, path: string;
    headers: seq[HttpHeaderPair]; body: string): string {.role: dataWriter.} =
  ## The text of the request (the checks were made before).
  result = meth & " " & path & " HTTP/1.1\r\nHost: " & host &
    (if port != 443: ":" & $port else: "") &
    "\r\nUser-Agent: Torii-Bifrost\r\nAccept: */*\r\nConnection: close\r\n"
  for h in headers:
    result.add(h.name & ": " & h.value & "\r\n")
  if meth == "POST":
    result.add("Content-Length: " & $body.len & "\r\n")
  result.add("\r\n")
  result.add(body)

proc httpsRequest*(host: string; port: int; meth, path: string;
    headers: seq[HttpHeaderPair]; body: string; roots: seq[ByteSeq];
    nowUnix: int64 = getTime().toUnix(); timeoutMs: int = 15_000;
    maxReplyBytes: int = 8_388_608): HttpsReply {.role: orchestrator.} =
  ## host/port/meth/path/headers/body: the request; roots/nowUnix: whom to
  ## believe and the time; timeoutMs: the time for everything; maxReplyBytes:
  ## the largest reply -> the reply, or why there is none.
  var
    problem: string = requestProblem(host, meth, path, headers)
    ex: Answer[ByteSeq] = default(Answer[ByteSeq])
    resp: ClientResponse = default(ClientResponse)
  result = HttpsReply(ok: false, status: 0, headers: @[], body: "", err: problem)
  if problem.len > 0:
    return
  if port < 1 or port > 65535:
    result.err = "the port must be 1 - 65535"
    return
  ex = tlsClientExchange(host, port, stringToBytes(encodeRequest(host, port,
    meth, path, headers, body)), roots, nowUnix, timeoutMs, maxReplyBytes)
  if not ex.ok:
    result.err = ex.err
    return
  resp = parseHttpClientResponse(bytesToString(ex.value), maxReplyBytes)
  if not resp.ok:
    result.err = resp.err
    return
  result = HttpsReply(ok: true, status: resp.status, headers: resp.headers,
    body: resp.body, err: "")
