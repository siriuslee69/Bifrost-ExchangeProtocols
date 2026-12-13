## -------------------------------------------------------------------
## Host Literal <- host text and host names, as TCP and UDP both read them
## -------------------------------------------------------------------
##
## One copy for both `tcp_ops` and `udp_ops`.
##
##   normalizeHostLiteral("  [::1] ")  ->  "::1"      brackets and blanks go
##   normalizeHostLiteral("10.0.0.7")  ->  "10.0.0.7" nothing to remove
##
## A listener on "::" (every IPv6 address) can also take IPv4 clients, when
## the system is asked to: `maybeEnableDualStackWildcard`. The two sockets
## below are the same socket seen twice:
##
##   [ listener on "::" ] <- IPv6 client
##   [ dual-stack on    ] <- IPv4 client, shown as ::ffff:a.b.c.d

import std/[net, nativesockets, options, strutils]
when not defined(windows):
  import std/posix

import ./types
import runePragmas

proc normalizeHostLiteral*(h: string): string {.role: parser.} =
  ## h: a host text, maybe with blanks or the [ ] of an IPv6 literal.
  ## Returns the host with both removed.
  result = h.strip()
  if result.len >= 2 and result[0] == '[' and result[^1] == ']':
    result = result[1 .. ^2]

proc maybeEnableDualStackWildcard*(sock: Socket, host: string) {.role: helper.} =
  ## sock: IPv6 listener candidate whose wildcard bind may need dual-stack mode.
  ## host: normalized bind host literal.
  if host != "::":
    return
  when not defined(windows):
    try:
      setSockOptInt(sock.getFd(), int(toInt(IPPROTO_IPV6)), int(posix.IPV6_V6ONLY),
        0)
    except CatchableError:
      discard

## One host name -> every address worth trying, in order:
##
##   "10.0.0.7"    -> 10.0.0.7 (IPv4)           already an address
##   "localhost"   -> ::1, then 127.0.0.1       a listener may hold only one
##   "example.org" -> what the resolver says, each address once

type
  HostTarget* {.role: preparedData.} = object
    ## One address a host name stands for, with the family of its socket.
    host*: string
    domain*: Domain

proc isIpv6Host(h: string): bool {.role: parser.} =
  ## h: a normalized host. A colon appears in an IPv6 literal and nowhere else.
  result = h.contains(':')

proc addTarget(R: var seq[HostTarget], host: string, d: Domain) {.role: truthBuilder.} =
  ## R/host/d: one more address, unless it is there already.
  if HostTarget(host: host, domain: d) notin R:
    R.add(HostTarget(host: host, domain: d))

proc collectTargets(R: var seq[HostTarget], aiList: ptr AddrInfo) {.
    role: truthBuilder.} =
  ## R/aiList: every address the resolver returned, in a family we know.
  var
    it: ptr AddrInfo = aiList
    known: Option[Domain] = none(Domain)
  while it != nil:
    known = toKnownDomain(it.ai_family)
    if known.isSome and known.get() != AF_UNSPEC:
      R.addTarget(normalizeHostLiteral(getAddrString(it.ai_addr)), known.get())
    it = it.ai_next

proc hostTargets*(h: string, kind: SockType, proto: Protocol): seq[HostTarget] {.
    role: dataFetcher.} =
  ## h: an address or a name. kind/proto: the socket it is for (stream and TCP,
  ## or datagram and UDP). Never empty: a name nobody knows comes back as it
  ## is, so the connect that follows reports it.
  var
    clean: string = normalizeHostLiteral(h)
    aiList: ptr AddrInfo = nil
  if isIpv6Host(clean):
    return @[HostTarget(host: clean, domain: AF_INET6)]
  if clean.toLowerAscii() == "localhost":
    return @[HostTarget(host: "::1", domain: AF_INET6),
      HostTarget(host: "127.0.0.1", domain: AF_INET)]
  try:
    aiList = getAddrInfo(clean, Port(0), AF_UNSPEC, kind, proto)
    result.collectTargets(aiList)
  except CatchableError:
    discard
  finally:
    if aiList != nil:
      freeAddrInfo(aiList)
  if result.len == 0:
    result.add(HostTarget(host: clean, domain: AF_INET))

proc formatHostPort*(h: string, p: uint16): string {.role: dataWriter.} =
  ## h/p: "host:port", with the [ ] an IPv6 address needs.
  var
    clean: string = normalizeHostLiteral(h)
  result = (if isIpv6Host(clean): "[" & clean & "]" else: clean) & ":" & $p

proc splitHostPort(s: string): tuple[host, port: string] {.role: parser.} =
  ## s: "host:port" or "[v6]:port" -> its two halves, both "" when it is
  ## neither. "::1:80" is refused: which colon starts the port is a guess.
  var
    cut: int = s.rfind(':')
  if cut <= 0 or cut >= s.len - 1:
    return ("", "")
  if s[0] == '[':
    if s.find(']') != cut - 1:
      return ("", "")
  elif s.find(':') != cut:
    return ("", "")
  result = (normalizeHostLiteral(s[0 ..< cut]), s[cut + 1 .. ^1])

proc parseHostPort*(s, scheme: string): tuple[ok: bool, a: TransportAddress] {.
    role: sanitizer.} =
  ## s/scheme: an address a person or another machine wrote, with or without
  ## `scheme` ("tcp://") in front. Any other scheme, port 0 and a port past
  ## 65535 are refused.
  var
    raw: string = s.strip()
    half: tuple[host, port: string] = ("", "")
    p: int = 0
  if raw.startsWith(scheme):
    raw = raw[scheme.len .. ^1].strip()
  if raw.contains("://"):
    return
  half = splitHostPort(raw)
  if half.host.len == 0:
    return
  try:
    p = parseInt(half.port)
    if p <= 0 or p > int(high(uint16)):
      return
    result.a = initTransportAddress(half.host, uint16(p))
    result.ok = true
  except ValueError:
    result.ok = false
