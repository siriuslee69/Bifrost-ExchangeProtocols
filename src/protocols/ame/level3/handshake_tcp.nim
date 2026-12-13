## -------------------------------------------------------------------------
## AME Handshake over TCP <- a stream link for the one handshake driver
## -------------------------------------------------------------------------
##
## The walk itself lives in handshake_driver.nim. This file says only what a
## stream does differently:
##
##   sending      one length-prefixed TCP frame per record
##   receiving    exactly one frame; it MUST be one of the awaited records,
##                because a stream neither loses nor repeats -- anything else
##                is a broken or hostile peer, and the handshake ends
##   opening      the initiator opens with a hello (no probe): the stream
##                already proved the address by connecting
##   admission    the responder reads one hello. If the policy wants a cookie
##                and the hello has none, it sends a retry and reads the
##                retried hello -- before ANY key work
##
##   client                                            server
##   ------                                            ------
##   ameTcpClientHandshake()                           ameTcpServerHandshake()
##       |  send hello                                     |  read hello
##       |                                                 |  cookie ok? ---> no: send retry
##       |  <-- maybe a retry, then send the hello again   |
##       |                                                 |  send server hello
##       |  read server hello, check who the server is     |
##       |  send finish                                    |  read finish, check the client
##       |                                                 |
##       +-------- both return a ready AmeSession ---------+
##
## Note on the clock: certificate validity is judged against `nowUnix`, which
## the CALLER supplies. This file does not read the system clock.

import std/net

import ../../types
import ../types
import ../../transport/types as transport_types
import ../../transport/tcp_ops
import ./handshake
import ./handshake_wire
import ./handshake_transport
import ./handshake_driver
import runePragmas
import protocols/containers/answer

export handshake_transport

type
  AmeTcpHandshakeLink {.role: truthState.} = object
    ## One connected stream and how long one read may wait.
    sock: Socket
    timeoutMs: int

proc peerIdBytes(a: TransportAddress): ByteSeq {.role: helper.} =
  ## a: the remote address turned into stable bytes for the cookie.
  var
    text: string = formatTcpAddress(a)
    i: int = 0
  result.setLen(text.len)
  while i < text.len:
    result[i] = uint8(ord(text[i]))
    i = i + 1

proc sendAmeHandshakeRecord(link: var AmeTcpHandshakeLink, frame: ByteSeq,
    cookie: ByteSeq) {.role: dataWriter.} =
  ## link/frame/cookie: one record as one TCP frame; the cookie is already
  ## inside the hello, a stream needs it nowhere else.
  sendTcpFrame(link.sock, frame)

proc receiveAmeHandshakeRecord(link: var AmeTcpHandshakeLink,
    wanted: openArray[AmeHandshakeExpect], sessionId: uint64,
    resend: ByteSeq): Answer[AmeHandshakeFrame] {.role: dataFetcher.} =
  ## link/wanted/sessionId/resend: read exactly one record. It must be one of
  ## `wanted`; a stream never resends, so `resend` is not used.
  var
    got: Answer[ByteSeq] = recvTcpFrame(link.sock, link.timeoutMs,
      uint32(ameHandshakeMaxRecordBytes))
    frame: AmeHandshakeFrame = default(AmeHandshakeFrame)
  if not got.ok and got.err.len == 0:
    return refuse[AmeHandshakeFrame]("AME handshake peer closed the connection")
  if not got.ok:
    return refuse[AmeHandshakeFrame](got.err)
  try:
    frame = decodeAmeHandshakeFrame(got.value)
    requireExpectedFrame(frame, wanted, sessionId)
  except CatchableError as e:
    return refuse[AmeHandshakeFrame](e.msg)
  result = answer(frame)

proc retryTcpHello(link: var AmeTcpHandshakeLink, c: AmeResponderPolicy,
    peerId: ByteSeq, nowUnix: int64, sessionId: uint64):
    Answer[AmeClientHello] {.role: orchestrator.} =
  ## link/c/peerId/nowUnix/sessionId: send a cookie, read the retried hello,
  ## and refuse it unless it carries that cookie back.
  var
    retry: AmeHelloRetry = AmeHelloRetry(sessionId: sessionId,
      cookie: issueAmeCookie(c.cookieSecret, peerId, nowUnix, sessionId))
    got: Answer[AmeHandshakeFrame] = default(Answer[AmeHandshakeFrame])
    hello: AmeClientHello = default(AmeClientHello)
  try:
    sendTcpFrame(link.sock, encodeAmeHelloRetryFrame(retry))
  except CatchableError as e:
    return refuse[AmeClientHello]("AME hello retry send failed: " & e.msg)
  got = receiveAmeHandshakeRecord(link, [ameExpectRetriedHello], sessionId, @[])
  if not got.ok:
    return passOn[AmeClientHello, AmeHandshakeFrame](got)
  try:
    hello = decodeAmeClientHello(got.value.record)
  except CatchableError as e:
    return refuse[AmeClientHello](e.msg)
  if not ameCookieValid(c.cookieSecret, peerId, nowUnix, hello.sessionId, hello.cookie):
    return refuse[AmeClientHello]("AME hello retry cookie is invalid")
  result = answer(hello)

proc admitTcpHello(link: var AmeTcpHandshakeLink, c: AmeResponderPolicy,
    remote: TransportAddress, nowUnix: int64): Answer[AmeClientHello] {.
    role: orchestrator.} =
  ## link/c/remote/nowUnix: the first hello, and -- when the policy wants a
  ## cookie and the hello has no valid one -- a retry and the retried hello.
  ## The cookie round trip comes before ANY key work, so a flood of hellos
  ## from forged addresses costs one small tag computation each.
  var
    got: Answer[AmeHandshakeFrame] = receiveAmeHandshakeRecord(link,
      [ameExpectHello], 0'u64, @[])
    hello: AmeClientHello = default(AmeClientHello)
    peerId: ByteSeq = peerIdBytes(remote)
  if not got.ok:
    return passOn[AmeClientHello, AmeHandshakeFrame](got)
  try:
    hello = decodeAmeClientHello(got.value.record)
  except CatchableError as e:
    return refuse[AmeClientHello](e.msg)
  if not c.requireCookie or
      ameCookieValid(c.cookieSecret, peerId, nowUnix, hello.sessionId, hello.cookie):
    return answer(hello)
  result = retryTcpHello(link, c, peerId, nowUnix, hello.sessionId)

proc ameTcpServerHandshake*(sock: Socket, c: AmeResponderPolicy,
    remote: TransportAddress, nowUnix: int64,
    timeoutMs: int = 4000,
    sessionId: uint64 = 0'u64): AmeHandshakeOutcome {.role: orchestrator,
    tag: "appApi|networkSurface".} =
  ## sock/c/remote/nowUnix/timeoutMs/sessionId: run the responder side to
  ## completion and hand back a session that is ready to carry data.
  ##
  ## `nowUnix` is the trusted wall clock certificates are judged against.
  ## `sessionId` overrides the id the client proposed; 0 keeps the client's.
  var
    link: AmeTcpHandshakeLink = AmeTcpHandshakeLink(sock: sock,
      timeoutMs: timeoutMs)
    hello: Answer[AmeClientHello] = admitTcpHello(link, c, remote, nowUnix)
  if not hello.ok:
    result.err = hello.err
    return
  result = ameHandshakeOutcome(driveAmeResponder(link, c, hello.value,
    nowUnix), sessionId)

proc ameTcpClientHandshake*(sock: Socket, c: AmeInitiatorPolicy,
    sessionId: uint64, nowUnix: int64,
    timeoutMs: int = 4000): AmeHandshakeOutcome {.role: orchestrator,
    tag: "appApi|networkSurface".} =
  ## sock/c/sessionId/nowUnix/timeoutMs: run the initiator side to completion.
  var
    link: AmeTcpHandshakeLink = AmeTcpHandshakeLink(sock: sock,
      timeoutMs: timeoutMs)
  result = ameHandshakeOutcome(driveAmeInitiator(link, c, sessionId, nowUnix,
    probeFirst = false), sessionId)
