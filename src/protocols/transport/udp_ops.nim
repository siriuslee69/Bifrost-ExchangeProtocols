## -------------------------------------------------------
## UDP Ops <- generic datagram UDP helpers for protocol repos
## -------------------------------------------------------

import std/[net, nativesockets, options, strutils, oserrors]
when not defined(windows):
  import std/posix

import ../types
import ../byte_codec
import ./types
import ./socket_write
import ./host_literal
import ./wait_readable
import runePragmas

proc formatUdpAddress*(a: TransportAddress): string {.role: truthBuilder.} =
  ## formatUdpAddress: format UDP address.
  var
    host: string = ""
  host = a.host.strip()
  if host.len >= 2 and host[0] == '[' and host[^1] == ']':
    host = host[1 .. ^2]
  if host.contains(':'):
    result = "[" & host & "]:" & $a.port
  else:
    result = host & ":" & $a.port

type
  ResolvedUdpTarget = object
    host: string
    domain: Domain

proc addResolvedUdpTarget(order: var seq[ResolvedUdpTarget], host: string,
    d: Domain) {.role: dataWriter.} =
  ## order: unique resolution order collected for one host name.
  ## host/d: newly resolved literal host and matching socket family.
  var
    i: int = 0
  while i < order.len:
    if order[i].domain == d and order[i].host == host:
      return
    i = i + 1
  order.add(ResolvedUdpTarget(host: host, domain: d))

proc collectUdpTargets(R: var seq[ResolvedUdpTarget], aiList: ptr AddrInfo) {.
    role: truthBuilder.} =
  ## R/aiList: every address the resolver returned, in a family we know.
  var
    it: ptr AddrInfo = aiList
    known: Option[Domain] = none(Domain)
  while it != nil:
    known = toKnownDomain(it.ai_family)
    if known.isSome and known.get() != AF_UNSPEC:
      addResolvedUdpTarget(R, normalizeHostLiteral(getAddrString(it.ai_addr)), known.get())
    it = it.ai_next

proc resolvedUdpTargets(h: string): seq[ResolvedUdpTarget] {.role: helper.} =
  ## h: UDP host literal or hostname whose concrete targets should be tried.
  var
    clean: string = ""
    aiList: ptr AddrInfo = nil
  clean = normalizeHostLiteral(h)
  if clean.contains(':'):
    result.add(ResolvedUdpTarget(host: clean, domain: AF_INET6))
    return
  if clean.toLowerAscii() == "localhost":
    addResolvedUdpTarget(result, "::1", AF_INET6)
    addResolvedUdpTarget(result, "127.0.0.1", AF_INET)
    return
  try:
    aiList = getAddrInfo(clean, Port(0), AF_UNSPEC, SOCK_DGRAM, IPPROTO_UDP)
    collectUdpTargets(result, aiList)
  except CatchableError:
    discard
  finally:
    if aiList != nil:
      freeAddrInfo(aiList)
  if result.len == 0:
    result.add(ResolvedUdpTarget(host: clean, domain: AF_INET))

proc parseUdpHostPort(rawInput: string): tuple[ok: bool, host: string, port: uint16] {.role: parser.} =
  ## parseUdpHostPort: parse UDP host port.
  var
    raw: string = ""
    idx: int = 0
    endBracket: int = 0
    hostPart: string = ""
    portRaw: string = ""
    p: int = 0
  raw = rawInput.strip()
  if raw.len == 0:
    return
  if raw.startsWith("udp://"):
    raw = raw[6 .. ^1]
  elif raw.find("://") >= 0:
    return
  raw = raw.strip()
  if raw.len == 0:
    return
  if raw.find("://") >= 0:
    return
  if raw[0] == '[':
    endBracket = raw.find(']')
    if endBracket <= 0:
      return
    if endBracket + 2 >= raw.len or raw[endBracket + 1] != ':':
      return
    hostPart = raw[1 ..< endBracket]
    portRaw = raw[endBracket + 2 .. ^1]
  else:
    idx = raw.rfind(':')
    if idx <= 0 or idx >= raw.len - 1:
      return
    hostPart = raw[0 ..< idx]
    portRaw = raw[idx + 1 .. ^1]
    if raw.find(':') != idx:
      return

  hostPart = normalizeHostLiteral(hostPart)
  if hostPart.len == 0:
    return
  try:
    hostPart = initTransportAddress(hostPart, 1'u16).host
  except ValueError:
    return

  try:
    p = parseInt(portRaw)
    if p <= 0 or p > int(high(uint16)):
      return
    result.ok = true
    result.host = hostPart
    result.port = uint16(p)
  except CatchableError:
    result.ok = false

proc udpDomainForHost(h: string): Domain {.role: helper.} =
  ## udpDomainForHost: build UDP domain for host.
  result = resolvedUdpTargets(h)[0].domain

proc wildcardUdpBindHost*(h: string): string {.role: helper.} =
  ## h: remote or configured UDP host whose resolved family selects wildcard bind.
  if udpDomainForHost(h) == AF_INET6:
    result = "::"
  else:
    result = "0.0.0.0"

proc parseUdpAddress*(s: string): tuple[ok: bool, a: TransportAddress] {.role: parser.} =
  ## parseUdpAddress: parse UDP address.
  var
    p: tuple[ok: bool, host: string, port: uint16] = (false, "", 0'u16)
  p = parseUdpHostPort(s)
  if not p.ok:
    return
  result.a.host = p.host
  result.a.port = p.port
  result.ok = true

proc setUdpReceiveBuffer*(sock: Socket, bytes: int): bool {.role: actor.} =
  ## sock: an already-bound UDP socket.
  ## bytes: how much the kernel should hold for it. Zero leaves the default.
  ##
  ## Why a datagram server needs this, and a client usually does not.
  ##
  ## A UDP socket has ONE queue. Everything that arrives while the program is
  ## busy elsewhere waits in it, and when it is full the kernel throws the next
  ## datagram away without telling anybody -- no error, no signal, nothing on
  ## the wire. It is counted, and only there:
  ##
  ##   /proc/net/snmp   the RcvbufErrors column, for the whole machine
  ##   /proc/net/udp    the last column, per socket
  ##
  ## The default is generous for one conversation and small for a server. A
  ## soak with forty-eight peers sending chunked packages at one listener lost
  ## tens of thousands of datagrams that way, in BURSTS -- a full queue drops
  ## everything until it drains -- and a burst is far more damaging than the
  ## same number of scattered losses: the ratchet on the far side refuses a gap
  ## wider than the reordering it has measured, and a burst is exactly such a
  ## gap.
  ##
  ## The kernel may give less than asked. Linux doubles the value for its own
  ## bookkeeping and then caps it at `net.core.rmem_max`, so asking for four
  ## megabytes on a machine capped at two gives two. That is not an error and
  ## is not reported here: a smaller queue is still a queue.
  ##
  ## Returns false only where the option could not be set at all.
  if bytes <= 0:
    return true
  try:
    setSockOptInt(sock.getFd(), int(SOL_SOCKET), int(SO_RCVBUF), bytes)
    result = true
  except CatchableError:
    result = false
proc bindUdp*(a: TransportAddress, recvBufferBytes: int = 0): Socket {.
    role: truthBuilder.} =
  ## a: local address to bind.
  ## recvBufferBytes: how much the kernel should queue for this socket, or 0
  ## for its default. See `setUdpReceiveBuffer` for why a server wants more.
  ##
  ## The socket is EXCLUSIVE: no other socket may hold its port. That is on
  ## purpose, and it matters most for port 0 ("any free port"):
  ##
  ##   with SO_REUSEADDR set        port 0 may hand out a port that is already
  ##                                held; two sockets then share it and the
  ##                                system gives each datagram to either one
  ##                                (1100 sockets: about 25 shared ports)
  ##   exclusive (this proc)        every port 0 socket gets a port of its own
  ##
  ## UDP has no waiting period after a close, so a restarted program binds its
  ## port again at once without the option. Several holders of ONE port are
  ## what `bindUdpShared` is for.
  var
    host: string = ""
  host = normalizeHostLiteral(a.host)
  result = newSocket(udpDomainForHost(host), SOCK_DGRAM, IPPROTO_UDP)
  maybeEnableDualStackWildcard(result, host)
  discard setUdpReceiveBuffer(result, recvBufferBytes)
  try:
    result.bindAddr(Port(a.port), host)
  except OSError:
    closeSocketQuietly(result)
    raise

proc udpPortInUse*(a: TransportAddress): bool {.role: parser.} =
  ## a: the address to test. True only when somebody already holds that exact
  ## port ("address in use"); a refusal for any other reason (a port below
  ## 1024 without permission, say) is not "in use" and is left for the real
  ## bind to report. Port 0 asks the system for any free port, so it is never
  ## taken. The probe is closed again at once.
  var
    host: string = normalizeHostLiteral(a.host)
    probe: Socket = nil
    code: int = 0
  if a.port == 0'u16:
    return false
  probe = newSocket(udpDomainForHost(host), SOCK_DGRAM, IPPROTO_UDP)
  try:
    probe.bindAddr(Port(a.port), host)
  except OSError:
    code = int(osLastError())
    when defined(windows):
      result = code == 10048
    else:
      result = code == int(EADDRINUSE)
  finally:
    closeSocketQuietly(probe)

proc bindUdpShared*(a: TransportAddress, recvBufferBytes: int = 0): tuple[
    sock: Socket, warning: string] {.role: truthBuilder.} =
  ## a/recvBufferBytes: as `bindUdp`.
  ## Binds a port that other sockets may hold at the same time, for several
  ## forwarders on one machine. `warning` is "" when the port was free and
  ## says so when it was already taken; the bind still goes ahead.
  ##
  ##   forwarder 1 ──┐                 The kernel hands each CLIENT (its address
  ##   forwarder 2 ──┼── port 9000     and port) to ONE of the sockets, always
  ##   forwarder 3 ──┘                 the same one. It does not choose by what
  ##                                   the forwarder leads to.
  ##
  ## So a shared port is for forwarders that lead to the SAME place (more
  ## workers on one port). Forwarders for different targets need different
  ## ports, or clients land on the wrong one.
  ##
  ## Every holder must bind with this proc. A plain `bindUdp` socket holds its
  ## port alone: a shared bind to that port is refused, and a plain bind to a
  ## shared port is refused too.
  ## Windows has no per-client split: there it only allows the second bind,
  ## and which socket gets a datagram is up to the system.
  var
    host: string = normalizeHostLiteral(a.host)
    taken: bool = udpPortInUse(a)
  result.sock = newSocket(udpDomainForHost(host), SOCK_DGRAM, IPPROTO_UDP)
  result.sock.setSockOpt(OptReuseAddr, true)
  when not defined(windows):
    result.sock.setSockOpt(OptReusePort, true)
  maybeEnableDualStackWildcard(result.sock, host)
  discard setUdpReceiveBuffer(result.sock, recvBufferBytes)
  try:
    result.sock.bindAddr(Port(a.port), host)
  except OSError as e:
    closeSocketQuietly(result.sock)
    raise newException(IOError, "UDP port " & $a.port &
      " could not be bound for sharing: " & e.msg)
  if taken:
    result.warning = "UDP port " & $a.port & " was already in use; sharing it."
    when defined(windows):
      result.warning.add(" Windows decides which socket gets a datagram.")
    else:
      result.warning.add(" Each client goes to one holder, so every holder" &
        " must lead to the same place.")

proc connectUdp*(a: TransportAddress, timeoutMs: int = 4000): Socket {.role: orchestrator.} =
  ## connectUdp: connect UDP.
  var
    host: string = ""
    targets: seq[ResolvedUdpTarget] = @[]
    sock: Socket = nil
    lastErr: string = ""
  host = normalizeHostLiteral(a.host)
  targets = resolvedUdpTargets(host)
  for target in targets:
    sock = newSocket(target.domain, SOCK_DGRAM, IPPROTO_UDP)
    try:
      sock.connect(target.host, Port(a.port), timeoutMs)
      return sock
    except CatchableError as e:
      lastErr = e.msg
      closeSocketQuietly(sock)
  if lastErr.len == 0:
    lastErr = "failed to connect UDP socket"
  raise newException(IOError, lastErr)

proc sendUdpDatagram*(sock: Socket, bs: ByteSeq) {.role: orchestrator.} =
  ## sendUdpDatagram: send UDP datagram.
  var
    body: string = ""
  body = bytesToString(bs)
  if body.len == 0:
    return
  writeAllSocket(sock, body)

proc sendUdpDatagram*(sock: Socket, a: TransportAddress, bs: ByteSeq) {.role: orchestrator.} =
  ## sendUdpDatagram: send UDP datagram.
  var
    body: string = ""
    host: string = ""
    targets: seq[ResolvedUdpTarget] = @[]
    lastErr: string = ""
  body = bytesToString(bs)
  if body.len == 0:
    return
  host = normalizeHostLiteral(a.host)
  targets = resolvedUdpTargets(host)
  for target in targets:
    try:
      sock.sendTo(target.host, Port(a.port), cstring(body), body.len,
        target.domain)
      return
    except CatchableError as e:
      lastErr = e.msg
  if lastErr.len == 0:
    lastErr = "failed to send UDP datagram"
  raise newException(IOError, lastErr)

proc recvUdpDatagram*(sock: Socket, maxBytes: int,
    timeoutMs: int = 4000): UdpDatagramResult {.role: orchestrator.} =
  ## recvUdpDatagram: receive UDP datagram.
  var
    fds: seq[SocketHandle] = @[]
    body: string = ""
    host: string = ""
    port: Port = Port(0)
    n: int = 0
  if maxBytes <= 0:
    result.ok = false
    result.err = "invalid max datagram size"
    return
  fds = @[sock.getFd()]
  if waitReadable(fds, timeoutMs) <= 0:
    result.ok = false
    result.err = "timed out waiting for datagram"
    return
  body = newString(maxBytes)
  try:
    # otter: door deadline waitReadable(fds, timeoutMs) answered just above: a datagram is waiting, recvFrom returns at once
    n = sock.recvFrom(body, maxBytes, host, port)
  except CatchableError as e:
    result.ok = false
    result.err = e.msg
    return
  if n < 0:
    result.ok = false
    result.err = "failed to receive datagram"
    return
  body.setLen(n)
  result.ok = true
  result.payload = stringToBytes(body)
  result.remote = initTransportAddress(host, uint16(port))
  result.err = ""
