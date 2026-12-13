## ---------------------------------------------------------------------
## HTTPS URL <- the five parts of an address, read once and checked
## ---------------------------------------------------------------------
##
## A certificate authority hands out addresses (where to ask next). They are a
## stranger's text, and a client that follows any of them can be steered to a
## machine the stranger could never reach itself. So an address is read ONCE
## into a value, and a value is compared with the address the client started from:
##
##   https://acme.example:14000/dir/new-order?x=1
##   ───┬── ───────┬────── ──┬── ───────┬──────────
##   scheme      host     port       path (with the query), always begins with /
##
## Not accepted: another scheme, a user name or password (`@`), a fragment (`#`),
## a space or control byte, a backslash, an empty host, a host with anything but
## letters, digits, `-` and `.`, a port that is not 1 .. 65535, more than 2048 bytes.
## A missing port is 443; a missing path is `/`.

import std/strutils
import runePragmas

const
  httpsUrlMaxBytes* = 2048

type
  HttpsUrl* {.role: preparedData.} = object
    ok*: bool
    host*: string
      ## Lower case.
    port*: int
    path*: string
    err*: string

proc plainUrlText(s: string): bool {.role: sanitizer.} =
  ## s -> true when no byte is a control byte, a space, `#` or a backslash.
  result = true
  for c in s:
    if c <= ' ' or c == '\x7f' or c == '#' or c == '\\':
      return false

proc labelIsPlain(s: string): bool {.role: sanitizer.} =
  ## s -> true for one part of a host name: letters, digits and `-`, at least one.
  result = s.len > 0 and s.allCharsInSet({'a' .. 'z', 'A' .. 'Z', '0' .. '9', '-'})

proc hostIsPlain(h: string): bool {.role: sanitizer.} =
  ## h -> true for dot-separated plain labels, 253 characters at most.
  result = h.len <= 253
  for label in h.split('.'):
    result = result and labelIsPlain(label)

proc portOf(s: string): int {.role: parser.} =
  ## s -> the port, or -1 when s is not 1 to 5 digits in 1 .. 65535.
  var
    v: int = 0
  result = -1
  if s.len == 0 or s.len > 5 or not s.allCharsInSet({'0' .. '9'}):
    return
  v = parseInt(s)
  if v >= 1 and v <= 65535:
    result = v

proc parseHttpsUrl*(s: string): HttpsUrl {.role: parser.} =
  ## s: an address from outside -> its parts, or why it is refused.
  var
    rest: string = ""
    cut: int = 0
    authority: string = ""
    hostText: string = ""
    colon: int = 0
  result = HttpsUrl(ok: false, host: "", port: 443, path: "/", err: "")
  if s.len > httpsUrlMaxBytes or not plainUrlText(s):
    result.err = "the address is too long or holds a space, a control byte, # or \\"
    return
  if not s.startsWith("https://"):
    result.err = "the address does not begin with https://"
    return
  rest = s[8 .. ^1]
  cut = rest.find({'/', '?'})
  authority = (if cut < 0: rest else: rest[0 ..< cut])
  if cut >= 0:
    result.path = (if rest[cut] == '/': rest[cut .. ^1] else: "/" & rest[cut .. ^1])
  colon = authority.find(':')
  hostText = (if colon < 0: authority else: authority[0 ..< colon])
  if colon >= 0:
    result.port = portOf(authority[colon + 1 .. ^1])
  if result.port < 0 or not hostIsPlain(hostText):
    result.err = "the host or the port of the address is not plain"
    return
  result.host = hostText.toLowerAscii()
  result.ok = true

proc sameOrigin*(A, B: HttpsUrl): bool {.role: helper.} =
  ## A/B: two parsed addresses -> true when both are fine and name the same host and port.
  result = A.ok and B.ok and A.host == B.host and A.port == B.port
