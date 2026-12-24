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

proc encodeLen32*(v: uint32): string {.role: helper.} =
  ## encodeLen32: encode len 32.
  result = newString(4)
  result[0] = char(int(v and 0xFF'u32))
  result[1] = char(int((v shr 8) and 0xFF'u32))
  result[2] = char(int((v shr 16) and 0xFF'u32))
  result[3] = char(int((v shr 24) and 0xFF'u32))

proc decodeLen32*(s: string): uint32 {.role: parser.} =
  ## decodeLen32: decode len 32.
  if s.len != 4:
    return 0'u32
  result = uint32(uint8(s[0])) or
    (uint32(uint8(s[1])) shl 8) or
    (uint32(uint8(s[2])) shl 16) or
    (uint32(uint8(s[3])) shl 24)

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
    data: string = ""
  requireTcpFrameSendable(bs.len, maxFrameBytes)
  data = encodeLen32(uint32(bs.len))
  data.setLen(4 + bs.len)
  if bs.len > 0:
    copyMem(addr data[4], unsafeAddr bs[0], bs.len)
  writeAllSocket(sock, data)

proc recvExact(sock: Socket, n, timeoutMs: int):
    Answer[string] {.role: helper.} =
  ## sock: connected TCP socket.
  ## n: exact number of bytes to read.
  ## timeoutMs: per-read timeout.
  var
    chunk: string = ""
  result.value = ""
  while result.value.len < n:
    try:
      chunk = sock.recv(n - result.value.len, timeoutMs)
    except CatchableError as e:
      result.ok = false
      result.err = e.msg
      return
    if chunk.len == 0:
      result.ok = false
      result.err = ""
      return
    result.value.add(chunk)
  result.ok = true
  result.err = ""

proc recvTcpFrame*(sock: Socket, timeoutMs: int,
    maxFrameBytes: uint32 = maxTcpFrameBytes): Answer[ByteSeq] {.role: orchestrator.} =
  ## recvTcpFrame: receive TCP frame.
  var
    head: string = ""
    body: string = ""
    n: uint32 = 0'u32
    exact: Answer[string] =
      default(Answer[string])
  exact = recvExact(sock, 4, timeoutMs)
  if not exact.ok:
    result.ok = false
    if exact.err.len > 0:
      result.err = exact.err
    else:
      result.err = "failed to read frame length"
    return
  head = exact.value
  n = decodeLen32(head)
  if n > maxFrameBytes:
    result.ok = false
    return failed("frame length exceeds maximum")
  if n == 0'u32:
    result.ok = true
    result.value = @[]
    result.err = ""
    return
  exact = recvExact(sock, int(n), timeoutMs)
  if not exact.ok:
    result.ok = false
    if exact.err.len > 0:
      result.err = exact.err
    else:
      result.err = "failed to read full frame payload"
    return
  body = exact.value
  result.ok = true
  result.value = stringToBytes(body)
  result.err = ""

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
