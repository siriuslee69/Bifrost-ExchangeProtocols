## -------------------------------------------------------------------------
## AME Handshake Driver <- the one walk through the handshake, for every carrier
## -------------------------------------------------------------------------
##
## The handshake is four records in a fixed order. This file walks that order
## ONCE, for every carrier. It owns no socket and reads no clock. What it does
## not know -- how a record reaches the other side -- it asks of a "link".
##
## Def. 1 (link): any value that answers two calls.
##
##   sendAmeHandshakeRecord(link, frame, cookie)
##       puts one whole record on the way. Raises when it cannot.
##       cookie: the address cookie once the responder gave one, empty
##       before. A link that cuts records into pieces repeats it on every
##       piece (Nebel's packages); a plain socket ignores it.
##
##   receiveAmeHandshakeRecord(link, wanted, sessionId, resend): Answer[AmeHandshakeFrame]
##       the next record that is one of `wanted`, for `sessionId` (0 = any).
##       resend: the record this side sent last, byte for byte. A link that
##       loses things (a datagram socket) sends it again after a silent wait;
##       a stream ignores it, because a stream does not lose.
##
## A link may also answer a third call, to watch the walk:
##
##   noteAmeHandshakeRecord(link, kind, bytes)    called for each awaited
##                                                record that arrived
##
## Links today:
##
##   link                  file                     opens with    resends
##   --------------------  -----------------------  ------------  -------
##   AmeTcpHandshakeLink   handshake_tcp.nim        a hello       never
##   AmeDacHandshakeLink   handshake_dac.nim        a probe       yes
##   Nebel's link path     Nebel, transport.nim     a probe       never
##                                                  (records go in packages)
##
## The walk of the initiator (`driveAmeInitiator`):
##
##   probeFirst?  --yes-->  send probe  -->  await retry  -->  cookie
##        |                                                     |
##        no                                                    v
##        +-------------->  send hello (with the cookie, if any)
##                                      |
##                          await server hello  (or, once, a retry:
##                                      |        take its cookie, a FRESH
##                                      |        hello with fresh keys)
##                                      v
##                          finish: check who answered
##                                      |
##                          send finish  -->  done
##
## The walk of the responder (`driveAmeResponder`) starts AFTER admission.
## Admission -- deciding whose hello is worth key work -- differs by carrier
## and stays in each carrier's file: a stream has one peer, a datagram socket
## answers address probes from anybody without keeping any state.
##
##   admitted hello --> answer it --> send server hello --> await finish
##                                                              |
##                                         check the client <---+
##
## Why generic, not a pair of procs in an object: the hooks are picked when
## compiling, so a call costs nothing, and nothing has to be shared between
## threads (a server runs one handshake per thread).

import ../../types
import ../types
import ../level2/session
import ./handshake
import ./handshake_wire
import ./handshake_transport
import runePragmas

type
  AmeHandshakeExpect* {.role: configurator.} = object
    ## One record a walk is prepared to accept at this point.
    kind*: AmePacketKind
    step*: uint32

  AmeInitiatorWalk {.role: truthState.} = object
    ## Where one initiator walk stands.
    ## state:   the hello's secret keys, erased when the walk ends.
    ## cookie:  the responder's address cookie; empty until one came.
    ## pending: the record sent last, kept byte for byte for a resend.
    ##          Rebuilding a hello would make fresh keys and void its cookie.
    sessionId: uint64
    state: AmeClientHandshake
    cookie: ByteSeq
    pending: ByteSeq

const
  ameExpectRetry* = AmeHandshakeExpect(kind: ampkHelloRetry,
    step: ameHandshakeStepRetry)
  ameExpectServerHello* = AmeHandshakeExpect(kind: ampkServerHello,
    step: ameHandshakeStepServerHello)
  ameExpectFinish* = AmeHandshakeExpect(kind: ampkClientFinish,
    step: ameHandshakeStepFinish)
  ameExpectHello* = AmeHandshakeExpect(kind: ampkClientHello,
    step: ameHandshakeStepHello)
  ameExpectRetriedHello* = AmeHandshakeExpect(kind: ampkClientHello,
    step: ameHandshakeStepRetriedHello)

proc matchesExpected*(f: AmeHandshakeFrame,
    wanted: openArray[AmeHandshakeExpect]): bool {.inline, role: parser,
    tag: "validation".} =
  ## f/wanted: is this record one of those awaited? Both answers to a hello
  ## (server hello, retry) can be awaited at once, so this is a list.
  var
    i: int = 0
  while i < wanted.len:
    if f.kind == wanted[i].kind and f.step == wanted[i].step:
      return true
    i = i + 1

proc requireExpectedFrame*(f: AmeHandshakeFrame,
    wanted: openArray[AmeHandshakeExpect], sessionId: uint64) {.role: parser,
    tag: "validation".} =
  ## f/wanted/sessionId: refuse a record that is none of `wanted`, or that
  ## belongs to another session (sessionId 0 = any). For links that cannot
  ## skip a record, such as a stream.
  var
    i: int = 0
    kindSeen: bool = false
  while i < wanted.len:
    kindSeen = kindSeen or f.kind == wanted[i].kind
    i = i + 1
  if not kindSeen:
    raise newException(ValueError, "AME handshake record is out of order")
  if not matchesExpected(f, wanted):
    raise newException(ValueError, "AME handshake step number is wrong")
  if sessionId != 0'u64 and f.sessionId != sessionId:
    raise newException(ValueError, "AME handshake session id changed")

proc expectName*(e: AmeHandshakeExpect): string {.role: parser.} =
  ## e: the awaited record, in words, for an error that says what was missing.
  case e.kind
  of ampkHelloRetry: result = "address cookie"
  of ampkServerHello: result = "server hello"
  of ampkClientFinish: result = "client finish"
  of ampkClientHello: result = "client hello"
  else: result = "handshake record"

proc noteAmeHandshakeRecord*[L](link: var L, kind: AmePacketKind,
    bytes: int) {.inline, role: helper.} =
  ## link/kind/bytes: the default watcher -- it watches nothing. A link that
  ## wants to report progress declares its own, for its own type.
  discard

proc ameHandshakeOutcome*(r: AmeHandshakeResult,
    sessionId: uint64): AmeHandshakeOutcome {.role: truthBuilder.} =
  ## r/sessionId: a finished walk as a session ready to carry data.
  ## The peer trust rides into the session: initAmeSession requires it.
  result.peerTrust = r.peerTrust
  if not r.ok:
    result.err = r.err
    return
  result.connection = initAmeSession(r.auth, sessionId,
    peerTrust = r.peerTrust)
  result.ok = true

proc sendStep[L](link: var L, frame, cookie: ByteSeq, what: string) {.
    role: dataWriter.} =
  ## link/frame/cookie/what: one record out; a failure names the record.
  mixin sendAmeHandshakeRecord
  try:
    sendAmeHandshakeRecord(link, frame, cookie)
  except CatchableError as e:
    raise newException(IOError, "AME " & what & " send failed: " & e.msg)

proc awaitStep[L](link: var L, wanted: openArray[AmeHandshakeExpect],
    sessionId: uint64, resend: ByteSeq): AmeHandshakeFrame {.
    role: dataFetcher.} =
  ## link/wanted/sessionId/resend: the next awaited record, or a raise.
  mixin receiveAmeHandshakeRecord, noteAmeHandshakeRecord
  var
    got: Answer[AmeHandshakeFrame] = receiveAmeHandshakeRecord(link, wanted,
      sessionId, resend)
  if not got.ok:
    raise newException(IOError, got.err)
  noteAmeHandshakeRecord(link, got.value.kind, got.value.record.len)
  result = got.value

proc answersToHello(W: AmeInitiatorWalk): seq[AmeHandshakeExpect] {.
    role: parser.} =
  ## W: a hello without a cookie may be answered by a retry (once); a hello
  ## that carries one is answered by a server hello only.
  result = @[ameExpectServerHello]
  if W.cookie.len == 0:
    result.add(ameExpectRetry)

proc sendHello[L](link: var L, c: AmeInitiatorPolicy,
    W: var AmeInitiatorWalk) {.role: orchestrator.} =
  ## link/c/W: a fresh hello -- fresh KEM keys -- carrying the cookie if one
  ## came. A hello that answers a retry is marked as the retried one.
  clearAmeClientHandshake(W.state)
  W.state = beginAmeHandshake(W.sessionId, c.layout, c.initialTier, 1'u32,
    W.cookie, c.authentication)
  W.pending = encodeAmeClientHelloFrame(W.state.hello,
    retried = W.cookie.len > 0)
  sendStep(link, W.pending, W.cookie, "client hello")

proc probeForCookie[L](link: var L, W: var AmeInitiatorWalk) {.
    role: orchestrator.} =
  ## link/W: ask for an address cookie before any key work. The probe is
  ## small and the answer is the same size, so it cannot be used to amplify.
  W.pending = encodeAmeHandshakeProbe(W.sessionId)
  sendStep(link, W.pending, W.cookie, "address probe")
  W.cookie = readAmeHandshakeCookie(awaitStep(link, [ameExpectRetry],
    W.sessionId, W.pending), W.sessionId)

proc awaitServerHello[L](link: var L, c: AmeInitiatorPolicy,
    W: var AmeInitiatorWalk): AmeServerHello {.role: orchestrator.} =
  ## link/c/W: the responder's answer. A retry instead means "prove your
  ## address first": take its cookie, send a fresh hello, await again.
  var
    f: AmeHandshakeFrame = awaitStep(link, answersToHello(W), W.sessionId,
      W.pending)
  if f.kind == ampkHelloRetry:
    W.cookie = readAmeHandshakeCookie(f, W.sessionId)
    sendHello(link, c, W)
    f = awaitStep(link, [ameExpectServerHello], W.sessionId, W.pending)
  result = decodeAmeServerHello(c.layout, f.record)

proc driveAmeInitiator*[L](link: var L, c: AmeInitiatorPolicy,
    sessionId: uint64, nowUnix: int64, probeFirst: bool): AmeHandshakeResult {.
    role: orchestrator, tag: "appApi|networkSurface".} =
  ## link: how records travel (Def. 1).
  ## c: the initiator's policy. sessionId: the proposed id, never 0.
  ## nowUnix: the trusted wall clock certificates are judged against.
  ## probeFirst: open with an address probe (datagram links) rather than
  ##   with a hello (stream links).
  ## The result holds the session keys (auth) and whom the peer proved to be.
  var
    W: AmeInitiatorWalk = AmeInitiatorWalk(sessionId: sessionId)
    hello: AmeServerHello = default(AmeServerHello)
  if sessionId == 0'u64:
    return AmeHandshakeResult(err: "AME client session id must be positive")
  try:
    if probeFirst:
      probeForCookie(link, W)
    sendHello(link, c, W)
    hello = awaitServerHello(link, c, W)
  except CatchableError as e:
    clearAmeClientHandshake(W.state)
    return AmeHandshakeResult(err: e.msg)
  ## finishAmeHandshake erases the hello's secret keys whatever the outcome.
  result = finishAmeHandshake(W.state, hello, c.authentication,
    c.descriptor, c.identity, nowUnix, c.revokedSerials)
  if not result.ok:
    return
  ## The finish is sent ONCE. Nothing acknowledges it at this layer, so there
  ## is nothing to resend against; a lost finish shows as a first data frame
  ## that goes unanswered.
  try:
    sendStep(link, encodeAmeClientFinishFrame(sessionId, result.finish),
      W.cookie, "client finish")
  except CatchableError as e:
    result = AmeHandshakeResult(err: e.msg, peerTrust: result.peerTrust)

proc driveAmeResponder*[L](link: var L, c: AmeResponderPolicy,
    hello: AmeClientHello, nowUnix: int64): AmeHandshakeResult {.
    role: orchestrator, tag: "appApi|networkSurface".} =
  ## link: how records travel (Def. 1), already bound to the one peer.
  ## c: the responder's policy. hello: an ADMITTED hello (its cookie, when
  ## the policy asks for one, was checked by the carrier).
  ## nowUnix: the trusted wall clock.
  ## If the server hello is lost the initiator repeats its hello and a
  ## datagram link answers with the SAME server hello (`resend`): recomputing
  ## it would pick fresh keys and orphan the initiator's transcript.
  var
    answered: tuple[ok: bool, state: AmeServerHandshake, err: string] =
      answerAmeHandshake(hello, c.supported, c.authentication, c.descriptor,
        c.identity, c.params)
    frame: ByteSeq = @[]
    finish: AmeClientFinish = default(AmeClientFinish)
  if not answered.ok:
    return AmeHandshakeResult(err: answered.err)
  frame = encodeAmeServerHelloFrame(hello.sessionId, answered.state.serverHello)
  try:
    sendStep(link, frame, @[], "server hello")
    finish = decodeAmeClientFinish(awaitStep(link, [ameExpectFinish],
      hello.sessionId, frame).record)
  except CatchableError as e:
    clearAmeServerHandshake(answered.state)
    return AmeHandshakeResult(err: e.msg)
  ## acceptAmeHandshake erases the responder's secrets whatever the outcome.
  result = acceptAmeHandshake(answered.state, finish, nowUnix,
    c.revokedSerials)
