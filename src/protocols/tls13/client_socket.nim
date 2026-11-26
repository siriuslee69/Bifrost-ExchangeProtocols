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

import std/[monotimes, net, sequtils, strutils, times]
import ../types
import ../byte_codec
import ../transport/socket_read
import ./client_session
import runePragmas

const
  tlsClientReadChunk = 16_384
  tlsClientDefaultCap* = 8_388_608
    ## Largest reply taken: 8 MiB.

type
  TlsExchange* {.role: truthState.} = object
    ok*: bool
    data*: ByteSeq
      ## What the server sent after the handshake, in order.
    err*: string

proc msLeft(deadline: MonoTime): int {.role: parser.} =
  ## deadline -> milliseconds until it; 0 or less when it has passed.
  result = int((deadline - getMonoTime()).inMilliseconds)

proc tlsClientExchange*(host: string; port: int; request: ByteSeq;
    roots: seq[ByteSeq]; nowUnix: int64; timeoutMs: int;
    maxReplyBytes: int = tlsClientDefaultCap): TlsExchange {.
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
    session: Tls13ClientSession = default(Tls13ClientSession)
    got: Tls13ClientOutput = default(Tls13ClientOutput)
    buf: string = ""
    chunk: SocketReadResult = default(SocketReadResult)
    n: int = 0
    sent: bool = false
    connected: bool = false
    piece: ByteSeq = @[]
    hello: ByteSeq = @[]
  result = TlsExchange(ok: false, data: @[], err: "")
  cfg.trustedRootsDer = roots
  cfg.serverName = host
  cfg.alpn = @["http/1.1"]
  cfg.nowUnix = nowUnix
  try:
    session = initTls13ClientSession(cfg)
    sock.connect(host, Port(port), max(1, msLeft(deadline)))
    when defined(tlsTrace):
      stderr.writeLine("tls: connected, " & $msLeft(deadline) & " ms left")
    hello = session.startTls13Client()
    when defined(tlsTrace):
      stderr.writeLine("tls: ClientHello " & $hello.len & " bytes: " & hello.mapIt(toHex(int(it), 2)).join(""))
    sock.send(bytesToString(hello))
    while msLeft(deadline) > 0:
      # Not `sock.recv(size, timeout)`: that waits until `size` bytes have come,
      # and a server flight is shorter, so the answer would sit unread until the
      # deadline. readAvailableSocket takes what is there.
      chunk = readAvailableSocket(sock, tlsClientReadChunk, max(1, msLeft(deadline)))
      if chunk.timedOut:
        raise newException(TimeoutError, "no bytes from the server")
      if not chunk.ok:
        break
      n = chunk.data.len
      buf = chunk.data
      when defined(tlsTrace):
        stderr.writeLine("tls: read " & $n & " bytes")
      piece = stringToBytes(buf)
      got = session.feedTls13Client(piece)
      when defined(tlsTrace):
        stderr.writeLine("tls: out=" & $got.outbound.len & " connected=" & $got.connected & " closed=" & $got.closed & " err=" & got.err)
      if got.err.len > 0:
        result.err = got.err
        sock.close()
        return
      for o in got.outbound:
        sock.send(bytesToString(o))
      connected = connected or got.connected
      if connected and not sent:
        sock.send(bytesToString(session.encodeTls13ClientApplication(request)))
        sent = true
      for a in got.applicationData:
        result.data.add(a)
      if result.data.len > maxReplyBytes:
        result.err = "the reply is longer than " & $maxReplyBytes & " bytes"
        sock.close()
        return
      if got.closed:
        break
    if not connected:
      result.err = "the TLS handshake did not finish"
    elif msLeft(deadline) <= 0 and not sent:
      result.err = "timed out before the request could be sent"
    else:
      result.ok = true
  except TimeoutError:
    result.err = "no answer in time (" & $timeoutMs & " ms in all)"
  except OSError as ex:
    result.err = "cannot talk to " & host & ":" & $port & ": " & ex.msg
  except ValueError as ex:
    result.err = "TLS client setup: " & ex.msg
  sock.close()
