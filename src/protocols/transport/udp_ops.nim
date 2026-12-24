## -------------------------------------------------------
## UDP Ops <- generic datagram UDP helpers for protocol repos
## -------------------------------------------------------

import std/[net, nativesockets, oserrors]
when not defined(windows):
  import std/posix

import ../types
import ../byte_codec
import ./types
import ./socket_write
import ./host_literal
import ./wait_readable
import runePragmas

when defined(windows):
  const
    # winsock2.h; Nim's own Windows module does not name it
    SO_RCVBUF: cint = 0x1002

proc formatUdpAddress*(a: TransportAddress): string {.role: dataWriter.} =
  ## a: one address -> "host:port".
  result = formatHostPort(a.host, a.port)

proc parseUdpAddress*(s: string): tuple[ok: bool, a: TransportAddress] {.role: sanitizer.} =
  ## s: "host:port", with or without "udp://".
  result = parseHostPort(s, "udp://")

proc wildcardUdpBindHost*(h: string): string {.role: helper.} =
  ## h: remote or configured UDP host whose resolved family selects wildcard bind.
  if hostTargets(h, SOCK_DGRAM, IPPROTO_UDP)[0].domain == AF_INET6:
    result = "::"
  else:
    result = "0.0.0.0"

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
  result = newSocket(hostTargets(host, SOCK_DGRAM, IPPROTO_UDP)[0].domain, SOCK_DGRAM, IPPROTO_UDP)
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
  probe = newSocket(hostTargets(host, SOCK_DGRAM, IPPROTO_UDP)[0].domain, SOCK_DGRAM, IPPROTO_UDP)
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
  result.sock = newSocket(hostTargets(host, SOCK_DGRAM, IPPROTO_UDP)[0].domain, SOCK_DGRAM, IPPROTO_UDP)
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
    targets: seq[HostTarget] = @[]
    sock: Socket = nil
    lastErr: string = ""
  host = normalizeHostLiteral(a.host)
  targets = hostTargets(host, SOCK_DGRAM, IPPROTO_UDP)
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

## ------------------------------ one datagram -----------------------------
##
## A server sends thousands of datagrams to the same few addresses. Two things are
## therefore remembered per thread, and nothing else:
##
##   lastTarget   the address sent to last, already in the system's own form
##   lastSource   the address heard from last, already as text
##
## Both are found again by comparing, so a wrong hit is not possible.

type
  UdpTarget {.role: memory, expectedCount: 1, lifeCycle: lcForever.} = object
    ## host/port: as the caller wrote them; raw/n: the same for the system.
    host: string
    port: uint16
    raw: Sockaddr_storage
    n: SockLen

  UdpSource {.role: memory, expectedCount: 1, lifeCycle: lcForever.} = object
    raw: Sockaddr_storage
    n: SockLen
    remote: TransportAddress

const
  udpDatagramMax = 65_535
    ## The longest datagram UDP can carry.

var
  lastTarget {.threadvar.}: UdpTarget
  lastSource {.threadvar.}: UdpSource
  inbound {.threadvar.}: array[udpDatagramMax, uint8]
    ## Datagrams land here first; only what arrived is copied out.

proc sendUdpDatagram*(sock: Socket, bs: ByteSeq) {.role: orchestrator.} =
  ## sock/bs: one datagram on a connected socket.
  if bs.len > 0:
    writeAllSocket(sock, bytesToString(bs))

proc sendByName(sock: Socket, a: TransportAddress, bs: ByteSeq) {.role: orchestrator.} =
  ## sock/a/bs: a.host is a name. It is looked up, and each address tried in turn.
  var
    lastErr: string = "failed to send UDP datagram"
  for target in hostTargets(normalizeHostLiteral(a.host), SOCK_DGRAM, IPPROTO_UDP):
    try:
      sock.sendTo(target.host, Port(a.port), unsafeAddr bs[0], bs.len,
        target.domain)
      return
    except CatchableError as e:
      lastErr = e.msg
  raise newException(IOError, lastErr)

proc aimAt(a: TransportAddress): bool {.role: actor.} =
  ## a: made the `lastTarget`. False when a.host is a name, not a number.
  var
    host: string = ""
  if lastTarget.n > 0.SockLen and lastTarget.port == a.port and
      lastTarget.host == a.host:
    return true
  host = normalizeHostLiteral(a.host)
  if not isIpAddress(host):
    return false
  toSockAddr(parseIpAddress(host), Port(a.port), lastTarget.raw, lastTarget.n)
  lastTarget.host = a.host
  lastTarget.port = a.port
  result = true

proc sendUdpDatagram*(sock: Socket, a: TransportAddress, bs: ByteSeq) {.role: orchestrator.} =
  ## sock/a/bs: one datagram to one address.
  var
    sent: int = 0
  if bs.len == 0:
    return
  if not aimAt(a):
    sendByName(sock, a, bs)
    return
  sent = int(sendto(sock.getFd(), unsafeAddr bs[0], bs.len.cint, 0'i32,
    cast[ptr SockAddr](addr lastTarget.raw), lastTarget.n))
  if sent < 0:
    raise newException(IOError, osErrorMsg(osLastError()))

proc sourceText(raw: var Sockaddr_storage, n: SockLen): TransportAddress {.role: parser.} =
  ## raw/n: where a datagram came from, as the system says it. An IPv4 sender on an
  ## IPv6 socket comes back as plain "1.2.3.4": peers are looked up by this text.
  var
    port: uint16 = 0
  if n == lastSource.n and equalMem(addr raw, addr lastSource.raw, int(n)):
    return lastSource.remote
  # the port sits at the same place in an IPv4 and an IPv6 address
  port = nativesockets.ntohs(cast[ptr Sockaddr_in](addr raw).sin_port)
  result = initTransportAddress(getAddrString(cast[ptr SockAddr](addr raw)), port)
  lastSource = UdpSource(raw: raw, n: n, remote: result)

proc recvUdpDatagram*(sock: Socket, maxBytes: int,
    timeoutMs: int = 4000): Answer[Datagram] {.role: orchestrator.} =
  ## sock/maxBytes/timeoutMs: wait up to `timeoutMs` for one datagram of at
  ## most `maxBytes` bytes (a longer one is cut there by the system).
  var
    fds: seq[SocketHandle] = @[]
    raw: Sockaddr_storage = default(Sockaddr_storage)
    rawLen: SockLen = sizeof(Sockaddr_storage).SockLen
    n: int = 0
  if maxBytes <= 0:
    return failed("invalid max datagram size")
  fds = @[sock.getFd()]
  if waitReadable(fds, timeoutMs) <= 0:
    return failed("timed out waiting for datagram")
  # otter: door deadline waitReadable(fds, timeoutMs) answered just above: a datagram is waiting, recvfrom returns at once
  n = int(recvfrom(sock.getFd(), addr inbound[0], cint(min(maxBytes, udpDatagramMax)),
    0'i32, cast[ptr SockAddr](addr raw), addr rawLen))
  if n < 0:
    return failed(osErrorMsg(osLastError()))
  result = answer(Datagram(payload: @(inbound.toOpenArray(0, n - 1)),
    remote: sourceText(raw, rawLen)))
