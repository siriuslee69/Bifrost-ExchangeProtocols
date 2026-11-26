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
import runePragmas

const
  maxResponseHeadBytes* = 65_536
  maxResponseHeaders* = 100
  defaultMaxResponseBody* = 8_388_608

type
  HttpHeaderPair* = tuple[name: string, value: string]

  ClientResponse* {.role: truthState.} = object
    ok*: bool
    status*: int
    headers*: seq[HttpHeaderPair]
    body*: string
    err*: string

proc headerValue*(R: ClientResponse; name: string): string {.role: parser.} =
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

proc parseHeaderLine(l: string): tuple[ok: bool, h: HttpHeaderPair] {.
    role: parser.} =
  ## l: one header line -> its pair; not ok when there is no colon, the name
  ## is empty or holds a byte that is not a token character, or the value has
  ## a control byte.
  var
    c: int = l.find(':')
  result = (false, ("", ""))
  if c <= 0:
    return
  for ch in l[0 ..< c]:
    if ch notin {'a' .. 'z', 'A' .. 'Z', '0' .. '9', '-', '_'}:
      return
  for ch in l[c + 1 .. ^1]:
    if ch < ' ' and ch != '\t':
      return
  result = (true, (l[0 ..< c].toLowerAscii(), l[c + 1 .. ^1].strip()))

proc parseHead(R: var ClientResponse; head: string) {.role: parser.} =
  ## R/head: the response and the text before the empty line -> status and
  ## headers filled in, or R.err set.
  var
    lines: seq[string] = head.split("\r\n")
    one: tuple[ok: bool, h: HttpHeaderPair] = (false, ("", ""))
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

proc decodeChunkedBody(body: string; cap: int): tuple[ok: bool, data: string,
    err: string] {.role: parser.} =
  ## body/cap: the bytes after the head, and the largest decoded size ->
  ## the decoded body, or why the framing is broken or cut.
  var
    d: ChunkedDecoder = initChunkedDecoder()
    r: ChunkedFeedResult = feedChunked(d, stringToBytes(body), int64(cap))
  if not r.ok:
    return (false, "", "the chunked body is broken: " & r.err)
  if not r.done:
    return (false, "", "the chunked body ends before its last chunk")
  result = (true, bytesToString(r.data), "")

proc parseHttpClientResponse*(raw: string;
    maxBodyBytes: int = defaultMaxResponseBody): ClientResponse {.
    role: parser.} =
  ## raw: everything the server sent (the connection was told to close) ->
  ## status, headers and body, or why it cannot be read.
  var
    e: int = raw.find("\r\n\r\n")
    cl: string = ""
    n: int = 0
    rest: string = ""
    dec: tuple[ok: bool, data: string, err: string] = (false, "", "")
  result = ClientResponse(ok: false, status: 0, headers: @[], body: "", err: "")
  if e < 0 or e > maxResponseHeadBytes:
    result.err = "no complete response head (" & $raw.len & " bytes read)"
    return
  parseHead(result, raw[0 ..< e])
  if result.err.len > 0:
    return
  rest = raw[e + 4 .. ^1]
  if "chunked" in result.headerValue("transfer-encoding").toLowerAscii():
    dec = decodeChunkedBody(rest, maxBodyBytes)
    if not dec.ok:
      result.err = dec.err
      return
    result.body = dec.data
  else:
    cl = result.headerValue("content-length")
    if cl.len > 0:
      if cl.len > 9 or not cl.allCharsInSet({'0' .. '9'}):
        result.err = "the Content-Length is not a plain number"
        return
      n = parseInt(cl)
      if n > maxBodyBytes or rest.len < n:
        result.err = "the body is cut or too long: " & $rest.len &
          " bytes arrived, " & $n & " promised"
        return
      result.body = rest[0 ..< n]
    else:
      if rest.len > maxBodyBytes:
        result.err = "the body is longer than " & $maxBodyBytes & " bytes"
        return
      result.body = rest
  result.ok = true
