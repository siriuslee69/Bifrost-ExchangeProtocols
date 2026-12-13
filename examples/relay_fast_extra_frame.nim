## -------------------------------------------------------------------------
## relayFastExtraFrame Example <- one link handshake, then end to end through it
## -------------------------------------------------------------------------
##
##   phone (0x30) ==link A==> router (0x10) ==link B==> nas (0x20)
##   192.0.2.30:40030          198.51.100.10:47656         192.0.2.20:40020
##
##   Every datagram is fed with the address it came from: address -> the
##   neighbour -> its link keys. Every frame that leaves names its address.
##
##   1. phone asks the router who it may reach   (AME frame, FOMKE-sealed)
##   2. phone and nas run an AM1P handshake       (inside ART route frames)
##   3. phone sends "hello nas" on that session   (inside an ART route frame)
##
## The router opens and re-seals only the 16-byte address of each route
## frame. It never holds the phone<->nas key, so it cannot read step 2 or 3.
##
## The two LINK sessions are made by a KEM exchange here, without sockets.
## In a program they come out of the ordinary AME handshake with the
## router, and every hand-over below is a datagram on a socket.

import runePragmas
import std/strutils

import bifrost_exchange_protocols
import ./relay_links

const
  idRouter: uint64 = 0x10'u64
  idNas: uint64 = 0x20'u64
  idPhone: uint64 = 0x30'u64
  e2eSession: uint64 = 0x5151'u64

proc text(A: openArray[uint8]): string {.role: helper.} =
  ## A: bytes shown as text.
  result = newString(A.len)
  for i, b in A:
    result[i] = char(b)

when isMainModule:
  var
    a: tuple[left, right: AmeSession] = linkPair()   # phone <-> router
    b: tuple[left, right: AmeSession] = linkPair()   # nas   <-> router
    phoneAt: TransportAddress = initTransportAddress("192.0.2.30", 40030'u16)
    nasAt: TransportAddress = initTransportAddress("192.0.2.20", 40020'u16)
    routerAt: TransportAddress = initTransportAddress("198.51.100.10", 47656'u16)
    router: RelayFastExtraFrame = initRelayFastExtraFrame(idRouter)
    phoneNode: RelayFastExtraFrame = initRelayFastExtraFrame(idPhone, 1)
    nasNode: RelayFastExtraFrame = initRelayFastExtraFrame(idNas, 1)
    step: RelayStep = default(RelayStep)
    dir: AmeRouteDirectory = default(AmeRouteDirectory)
    layout: AmeSuiteLayout = defaultBifrostConfig().ameLayout
    tier: AmeMaskTier = fullAmeMaskTier(layout, 1'u32)
    psk: seq[byte] = newSeq[byte](32)
    e2eAuth: AmeAuthentication = default(AmeAuthentication)
    client: AmeClientHandshake = default(AmeClientHandshake)
    server: Answer[AmeServerHandshake] = default(Answer[AmeServerHandshake])
    clientDone: AmeHandshakeResult = default(AmeHandshakeResult)
    serverDone: AmeHandshakeResult = default(AmeHandshakeResult)
    e2ePhone: AmeSession = default(AmeSession)
    e2eNas: AmeSession = default(AmeSession)

  proc phoneToNas(payload: openArray[uint8]): ByteSeq {.role: orchestrator.} =
    ## phone -> router -> nas. Returns what the nas node received.
    step = router.feedRelayFastExtraFrame(phoneAt,
      a.left.sealAmeRouteForward(idNas, payload), 0'u32)
    doAssert step.send[0].address == nasAt
    step = nasNode.feedRelayFastExtraFrame(routerAt, step.send[0].frame, 0'u32)
    doAssert step.event == reDelivered and step.frame.origin == idPhone
    result = step.frame.payload

  proc nasToPhone(payload: openArray[uint8]): ByteSeq {.role: orchestrator.} =
    ## nas -> router -> phone. Returns what the phone node received.
    step = router.feedRelayFastExtraFrame(nasAt,
      b.left.sealAmeRouteForward(idPhone, payload), 0'u32)
    doAssert step.send[0].address == phoneAt
    step = phoneNode.feedRelayFastExtraFrame(routerAt, step.send[0].frame, 0'u32)
    doAssert step.event == reDelivered and step.frame.origin == idNas
    result = step.frame.payload

  ## The router's directory, and its two links. Each endpoint holds the
  ## other end of its link, marked as a router.
  router.addRelayTarget(idNas, "nas", ["phone"])
  doAssert router.admitRelayNeighbour(a.right, idPhone, "phone", phoneAt,
    acrDac).ok
  doAssert router.admitRelayNeighbour(b.right, idNas, "nas", nasAt, acrDac).ok
  doAssert phoneNode.admitRelayNeighbour(a.left, idRouter, "router", routerAt,
    acrDac, router = true).ok
  doAssert nasNode.admitRelayNeighbour(b.left, idRouter, "router", routerAt,
    acrDac, router = true).ok

  ## 1. Who may I reach? (an ordinary AME frame, for the router itself)
  step = router.feedRelayFastExtraFrame(phoneAt, a.left.sealAmeRouteAsk(acrDac),
    0'u32)
  dir = a.left.openAmeRouteDirectory(acrDac, step.send[0].frame)
  for e in dir.entries:
    echo "phone sees     0x", toHex(e.id, 2), " ", e.name

  ## 2. An AM1P handshake with the nas, carried through the router.
  psk[0] = 0x42'u8
  e2eAuth = initAmePskAuthentication("phone-nas", psk)
  client = beginAmeHandshake(e2eSession, layout, tier, a = e2eAuth)
  server = answerAmeHandshake(decodeAmeClientHello(phoneToNas(
    encodeAmeClientHello(client.hello))), [initAmeTierPath(layout, [tier])],
    e2eAuth)
  doAssert server.ok, server.err
  clientDone = finishAmeHandshake(client, decodeAmeServerHello(layout,
    nasToPhone(encodeAmeServerHello(server.value.serverHello))), e2eAuth)
  serverDone = acceptAmeHandshake(server.value, decodeAmeClientFinish(
    phoneToNas(encodeAmeClientFinish(clientDone.finish))))
  doAssert clientDone.ok and serverDone.ok
  e2ePhone = initAmeSession(clientDone.auth, initAmeTierPath(layout, [tier]),
    e2eSession, peerTrust = clientDone.peerTrust)
  e2eNas = initAmeSession(serverDone.auth, initAmeTierPath(layout, [tier]),
    e2eSession, peerTrust = serverDone.peerTrust)
  echo "end to end     AM1P handshake done through the router"

  ## 3. A message on the end-to-end session, through the router.
  echo "nas got        \"", text(e2eNas.openAmeFrame(acrDac, phoneToNas(
    e2ePhone.sealAmeFrame(acrDac, "hello nas".toOpenArrayByte(0, 8)))).value.payload),
    "\" from 0x", toHex(idPhone, 2)
