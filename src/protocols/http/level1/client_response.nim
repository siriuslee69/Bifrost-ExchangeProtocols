## ---------------------------------------------------------------------
## HTTP Client Response <- read what a server answered, as a client
## ---------------------------------------------------------------------
##
## The server half of Bifrost reads REQUESTS; this is the other direction:
##
##   HTTP/1.1 201 Created\r\n
##   content-type: application/json\r\n          <- head: a status line and
##   replay-nonce: abc123\r\n                       "name: value" lines
##   \r\n
##   {"status":"valid"}                          <- body: by Content-Length,
##                                                  or chunked, or until close
##
## Everything a stranger wrote is bounded: a head of at most 64 KB and 100
## header lines; a number read from a header (the length) of at most 9 digits;
## a chunked body goes through `feedChunked`, which refuses a chunk size past
## 15 digits and a body past the cap. A header NAME is stored in lower case.

import std/strutils
import ../../types
import ../../byte_codec
import ./chunked_ops
import ../types
import runePragmas
import protocols/containers/answer

const
  maxResponseHeadBytes* = 65_536
  maxResponseHeaders* = 100
  defaultMaxResponseBody* = 8_388_608

proc headerValue*(R: HttpReply; name: string): string {.role: parser.} =
  ## R/name: a response and a header name in lower case -> its first value,
  ## "" when there is none.
  result = ""
  for h in R.headers:
    if h.name == name:
      return h.value

proc parseStatusLine(l: string): int {.role: parser.} =
  ## l: the first line -> the status code, or 0 when it is not "HTTP/1.x NNN".
  var
    p: seq[string] = l.split(' ', 2)
  result = 0
  if p.len < 2 or p[0] notin ["HTTP/1.1", "HTTP/1.0"]:
    return
  if p[1].len != 3 or not p[1].allCharsInSet({'0' .. '9'}):
    return
  result = parseInt(p[1])

proc parseHeaderLine(l: string): tuple[ok: bool, h: HeaderField] {.
    role: parser.} =
  ## l: one header line -> its pair; not ok when there is no colon, the name
  ## is empty or holds a byte that is not a token character, or the value has
  ## a control byte.
  var
    c: int = l.find(':')
  result = (false, HeaderField())
  if c <= 0:
    return
  for ch in l[0 ..< c]:
    if ch notin {'a' .. 'z', 'A' .. 'Z', '0' .. '9', '-', '_'}:
      return
  for ch in l[c + 1 .. ^1]:
    if ch < ' ' and ch != '\t':
      return
  result = (true, HeaderField(name: l[0 ..< c].toLowerAscii(),
    value: l[c + 1 .. ^1].strip()))

proc parseHead(R: var HttpReply; head: string) {.role: parser.} =
  ## R/head: the response and the text before the empty line -> status and
  ## headers filled in, or R.err set.
  var
    lines: seq[string] = head.split("\r\n")
    one: tuple[ok: bool, h: HeaderField] = (false, HeaderField())
  R.status = parseStatusLine(lines[0])
  if R.status == 0:
    R.err = "the status line is not HTTP/1.x and three digits"
    return
  if lines.len - 1 > maxResponseHeaders:
    R.err = "more than " & $maxResponseHeaders & " header lines"
    return
  for i in 1 ..< lines.len:
    one = parseHeaderLine(lines[i])
    if not one.ok:
      R.err = "a header line is not 'name: value'"
      return
    R.headers.add(one.h)

proc decodeChunkedBody(body: string; cap: int): Answer[string] {.
    role: parser.} =
  ## body/cap: the bytes after the head, and the largest decoded size ->
  ## the decoded body, or why the framing is broken or cut.
  var
    d: ChunkedDecoder = initChunkedDecoder()
    r: ChunkedFeedResult = feedChunked(d, stringToBytes(body), int64(cap))
  if not r.ok:
    return refuse[string]("the chunked body is broken: " & r.err)
  if not r.done:
    return refuse[string]("the chunked body ends before its last chunk")
  result = answer(bytesToString(r.data))

proc bodyByLength(rest, cl: string; cap: int): Answer[string] {.role: sanitizer.} =
  ## rest/cl/cap: the bytes after the head, the Content-Length as the server
  ## wrote it, and the largest body taken -> exactly that many bytes.
  var
    n: int = 0
  if cl.len > 9 or not cl.allCharsInSet({'0' .. '9'}):
    return refuse[string]("the Content-Length is not a plain number")
  n = parseInt(cl)
  if n > cap or rest.len < n:
    return refuse[string]("the body is cut or too long: " & $rest.len &
      " bytes arrived, " & $n & " promised")
  result = answer(rest[0 ..< n])

proc bodyOf(R: HttpReply; rest: string; cap: int): Answer[string] {.role: parser.} =
  ## R/rest/cap: the headers, the bytes after them, the largest body taken.
  ##
  ##   Transfer-Encoding: chunked   its chunks, joined
  ##   Content-Length: n            the next n bytes
  ##   neither                      everything until the server closed
  var
    cl: string = R.headerValue("content-length")
  if "chunked" in R.headerValue("transfer-encoding").toLowerAscii():
    return decodeChunkedBody(rest, cap)
  if cl.len > 0:
    return bodyByLength(rest, cl, cap)
  if rest.len > cap:
    return refuse[string]("the body is longer than " & $cap & " bytes")
  result = answer(rest)

proc parseHttpClientResponse*(raw: string;
    maxBodyBytes: int = defaultMaxResponseBody): HttpReply {.
    role: parser.} =
  ## raw: everything the server sent (the connection was told to close) ->
  ## status, headers and body, or why it cannot be read.
  var
    e: int = raw.find("\r\n\r\n")
    body: Answer[string] = default(Answer[string])
  result = HttpReply(ok: false, status: 0, headers: @[], body: "", err: "")
  if e < 0 or e > maxResponseHeadBytes:
    result.err = "no complete response head (" & $raw.len & " bytes read)"
    return
  parseHead(result, raw[0 ..< e])
  if result.err.len > 0:
    return
  body = bodyOf(result, raw[e + 4 .. ^1], maxBodyBytes)
  result.ok = body.ok
  result.body = body.value
  result.err = body.err
