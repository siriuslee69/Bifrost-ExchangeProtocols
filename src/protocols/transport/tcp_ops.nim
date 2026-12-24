## ----------------------------------------------------------------
## TCP Ops <- generic framed TCP helpers for protocol repos (IPv4/6)
## ----------------------------------------------------------------

import std/[net, nativesockets]
when not defined(windows):
  import std/posix

import ../types
import ../byte_codec
import ./types
import ./tls_ops
import ./socket_read
import ./socket_write
import ./host_literal
import ./wait_readable
import runePragmas
import protocols/containers/answer

const
  maxTcpFrameBytes* = 16_777_216'u32
  tcpAcceptTimeoutMs* = 30_000
    ## The longest `acceptTcpClient` waits for a client before it raises a
    ## TimeoutError. A caller that wants another time passes its own.

proc formatTcpAddress*(a: TransportAddress): string {.role: truthBuilder.} =
  ## formatTcpAddress: format TCP address.
  result = formatHostPort(a.host, a.port)

proc parseTcpAddress*(s: string): tuple[ok: bool, a: TransportAddress] {.role: sanitizer.} =
  ## s: "host:port", with or without "tcp://".
  result = parseHostPort(s, "tcp://")

proc requireTcpFrameSendable*(n: int,
    maxFrameBytes: uint32 = maxTcpFrameBytes) {.role: parser.} =
  ## n/maxFrameBytes: payload length and limit. The checks `sendTcpFrame`
  ## makes before its first byte, callable on their own so a caller can
  ## still undo work when they fail.
  if uint64(n) > uint64(high(uint32)):
    raise newException(ValueError, "TCP frame payload exceeds uint32 length")
  if uint64(n) > uint64(maxFrameBytes):
    raise newException(ValueError, "TCP frame payload exceeds maximum")

proc sendAtOnce(sock: Socket) {.role: configurator.} =
  ## The system usually holds a small write back until the other side has confirmed the
  ## one before it, and that side waits up to 40 ms before it confirms. A handshake is
  ## three small messages, so it stood still for 40 ms with nothing to do.
  sock.setSockOpt(OptNoDelay, true, cint(IPPROTO_TCP))

proc sendTcpFrame*(sock: Socket, bs: ByteSeq,
    maxFrameBytes: uint32 = maxTcpFrameBytes) {.role: orchestrator.} =
  ## sock: connected TCP socket.
  ## bs: payload bytes to send as one length-prefixed frame.
  ## maxFrameBytes: maximum accepted payload length before writing.
  ##
  ##   | length, 4 bytes, lowest first | payload |     one write, so one packet when small
  var
    data: ByteSeq = @[]
  requireTcpFrameSendable(bs.len, maxFrameBytes)
  data = newSeqOfCap[uint8](4 + bs.len)
  appendU32Le(data, uint32(bs.len))
  appendBytes(data, bs)
  writeAllSocket(sock, data)

proc recvTcpFrame*(sock: Socket, timeoutMs: int,
    maxFrameBytes: uint32 = maxTcpFrameBytes): Answer[ByteSeq] {.role: orchestrator.} =
  ## sock/timeoutMs: connected socket; the most the length, and then the payload, may take.
  ## maxFrameBytes: a frame that says it is longer is refused before room is made for it.
  var
    head: array[4, uint8] = default(array[4, uint8])
    n: uint32 = 0'u32
    body: ByteSeq = @[]
  readExactSocket(sock, head, timeoutMs).orReturn("frame length: ")
  n = readU32Le(head, 0)
  if n > maxFrameBytes:
    return failed("frame length exceeds maximum")
  body = newSeqUninit[uint8](int(n))
  readExactSocket(sock, body, timeoutMs).orReturn("frame payload: ")
  result.value = move(body)
  result.ok = true

proc openTcpTarget(target: HostTarget, port: uint16, timeoutMs: int,
    t: TlsConfig, host: string): Socket {.role: orchestrator.} =
  ## target/port/timeoutMs: connect to one resolved address; t/host: wrap
  ## it in TLS when enabled. A failure closes the socket and raises.
  result = newSocket(target.domain, SOCK_STREAM, IPPROTO_TCP)
  try:
    result.connect(target.host, Port(port), timeoutMs)
    sendAtOnce(result)
    if t.enabled:
      wrapSocketTls(result, t, trClient, host)
  except CatchableError:
    closeSocketQuietly(result)
    raise

proc connectTcp*(a: TransportAddress, timeoutMs: int,
    t: TlsConfig = defaultTlsConfig()): Socket {.role: orchestrator.} =
  ## connectTcp: connect TCP.
  var
    host: string = ""
    targets: seq[HostTarget] = @[]
    lastErr: string = ""
  host = normalizeHostLiteral(a.host)
  targets = hostTargets(host, SOCK_STREAM, IPPROTO_TCP)
  for target in targets:
    try:
      return openTcpTarget(target, a.port, timeoutMs, t, host)
    except CatchableError as e:
      lastErr = e.msg
  if lastErr.len == 0:
    lastErr = "failed to connect TCP socket"
  raise newException(IOError, lastErr)

proc connectTcp*(e: TcpEndpoint, timeoutMs: int): Socket {.role: orchestrator.} =
  ## connectTcp: connect TCP.
  result = connectTcp(e.address, timeoutMs, e.tls)

proc listenTcp*(a: TransportAddress): Socket {.role: orchestrator.} =
  ## listenTcp: listen TCP.
  var
    host: string = ""
  host = normalizeHostLiteral(a.host)
  result = newSocket(hostTargets(host, SOCK_STREAM, IPPROTO_TCP)[0].domain, SOCK_STREAM, IPPROTO_TCP)
  result.setSockOpt(OptReuseAddr, true)
  maybeEnableDualStackWildcard(result, host)
  result.bindAddr(Port(a.port), host)
  result.listen()

proc listenTcp*(e: TcpEndpoint): Socket {.role: orchestrator.} =
  ## listenTcp: listen TCP.
  result = listenTcp(e.address)

proc acceptTcpClient*(sock: Socket, t: TlsConfig = defaultTlsConfig(),
    timeoutMs: int = tcpAcceptTimeoutMs): Socket {.role: orchestrator.} =
  ## sock: the listening socket. t: how the client's connection is wrapped.
  ## timeoutMs: the longest wait for a client to arrive; a TimeoutError after
  ## that, so a server loop is never stuck inside one accept.
  var
    c: owned(Socket) = nil
    fds: seq[SocketHandle] = @[sock.getFd()]
  if waitReadable(fds, timeoutMs) <= 0:
    raise newException(TimeoutError, "no client within " & $timeoutMs & " ms")
  # otter: door deadline waitReadable(fds, timeoutMs) answered just above: a client is waiting, accept returns at once
  sock.accept(c)
  result = c
  sendAtOnce(result)
  if t.enabled:
    try:
      wrapSocketTls(result, t, trServer)
    except CatchableError:
      closeSocketQuietly(result)
      raise

proc acceptTcpClient*(sock: Socket, e: TcpEndpoint): Socket {.role: orchestrator.} =
  ## acceptTcpClient: accept TCP client.
  result = acceptTcpClient(sock, e.tls)
