## ---------------------------------------------------------------------
## TLS 1.3 Client Socket <- one request over a blocking socket, checked
## ---------------------------------------------------------------------
##
## The client engine (`client_session`) is a byte pump: it takes what arrived
## and hands back what to send. This driver moves those bytes over a plain
## blocking socket, once:
##
##   connect ─▶ ClientHello ─▶ ... server flight ...  (the chain is checked
##           ◀── handshake ends ──                     against the roots, the
##   request (cut into records by the engine) ─▶        name against the SAN)
##           ◀── reply bytes ... close_notify
##
## Every wait has a time: one deadline for the whole exchange. The reply is
## capped; a server that sends more is cut off. The caller gets the bytes
## the server sent AFTER the handshake, nothing else.

import std/[monotimes, net, times]
import ../types
import ../byte_codec
import ../transport/socket_read
import ./client_session
import runePragmas
import protocols/containers/answer

const
  tlsClientReadChunk = 16_384
  tlsClientDefaultCap* = 8_388_608
    ## Largest reply taken: 8 MiB.

type
  TlsRun {.role: truthState, tag: "tls|transport", expectedCount: 1, lifeCycle: lcJob.} = object
    ## One exchange under way.
    session: Tls13ClientSession
    connected: bool
    sent: bool
      ## The request is out; it goes once, when the handshake is done.
    over: bool
      ## Nothing more will come: the server closed, or the run was given up.
    reply: ByteSeq

template trace(s: string) {.role: helper.} =
  ## s: one line on stderr, only in a build with -d:tlsTrace.
  when defined(tlsTrace):
    stderr.writeLine("tls: " & s)

proc msLeft(deadline: MonoTime): int {.role: parser.} =
  ## deadline -> milliseconds until it; 0 or less when it has passed.
  result = int((deadline - getMonoTime()).inMilliseconds)

proc takePiece(R: var TlsRun; sock: Socket; piece, request: ByteSeq;
    cap: int): tuple[ok: bool, err: string] {.role: orchestrator, tag: "tls|transport".} =
  ## R/sock/piece/request/cap: bytes that arrived -> the engine's answer is
  ## sent, the request follows the handshake, what the server said is kept.
  var
    got: Tls13Output = R.session.feedTls13Client(piece)
  trace("read " & $piece.len & " bytes, out=" & $got.outbound.len & " connected=" &
    $got.connected & " closed=" & $got.closed & " err=" & got.err)
  if got.err.len > 0:
    return (false, got.err)
  for o in got.outbound:
    sock.send(bytesToString(o))
  R.connected = R.connected or got.connected
  if R.connected and not R.sent:
    sock.send(bytesToString(R.session.encodeTls13ClientApplication(request)))
    R.sent = true
  for a in got.applicationData:
    R.reply.add(a)
  if R.reply.len > cap:
    return (false, "the reply is longer than " & $cap & " bytes")
  R.over = got.closed
  result = (true, "")

proc pump(R: var TlsRun; sock: Socket; request: ByteSeq; cap: int;
    deadline: MonoTime): tuple[ok: bool, err: string] {.role: orchestrator, tag: "tls|transport".} =
  ## R/sock/request/cap/deadline: read until the server closes or the time is
  ## up, or something went wrong.
  ##
  ## Not `sock.recv(size, timeout)`: that waits until `size` bytes have come,
  ## and a server flight is shorter, so the answer would sit unread until the
  ## deadline. readAvailableSocket takes what is there.
  var
    chunk: SocketReadResult = default(SocketReadResult)
  while not R.over and msLeft(deadline) > 0:
    chunk = readAvailableSocket(sock, tlsClientReadChunk, max(1, msLeft(deadline)))
    if chunk.timedOut:
      raise newException(TimeoutError, "no bytes from the server")
    if not chunk.ok:
      break
    result = R.takePiece(sock, stringToBytes(chunk.data), request, cap)
    if not result.ok:
      return
  if not R.connected:
    return (false, "the TLS handshake did not finish")
  if not R.sent:
    return (false, "timed out before the request could be sent")
  result = (true, "")

proc tlsClientExchange*(host: string; port: int; request: ByteSeq;
    roots: seq[ByteSeq]; nowUnix: int64; timeoutMs: int;
    maxReplyBytes: int = tlsClientDefaultCap): Answer[ByteSeq] {.
    role: orchestrator, tag: "tls|transport".} =
  ## host/port/request/roots/nowUnix/timeoutMs/maxReplyBytes: where to connect
  ## (and the name the certificate must carry), the bytes to send once the
  ## handshake is done, the trusted roots, the time for the validity check,
  ## the time allowed for everything, and the cap on the reply -> what came
  ## back, or why the exchange failed.
  var
    sock: Socket = newSocket()
    deadline: MonoTime = getMonoTime() + initDuration(milliseconds = timeoutMs)
    cfg: Tls13ClientConfig = default(Tls13ClientConfig)
    R: TlsRun = default(TlsRun)
    went: tuple[ok: bool, err: string] = (false, "")
  cfg.trustedRootsDer = roots
  cfg.serverName = host
  cfg.alpn = @["http/1.1"]
  cfg.nowUnix = nowUnix
  try:
    R.session = initTls13ClientSession(cfg)
    sock.connect(host, Port(port), max(1, msLeft(deadline)))
    trace("connected, " & $msLeft(deadline) & " ms left")
    sock.send(bytesToString(R.session.startTls13Client()))
    went = R.pump(sock, request, maxReplyBytes, deadline)
  except TimeoutError:
    went = (false, "no answer in time (" & $timeoutMs & " ms in all)")
  except OSError as ex:
    went = (false, "cannot talk to " & host & ":" & $port & ": " & ex.msg)
  except ValueError as ex:
    went = (false, "TLS client setup: " & ex.msg)
  sock.close()
  if not went.ok:
    return refuse[ByteSeq](went.err)
  result = answer(R.reply)
