## -------------------------------------------------------------------------
## AME Mask Tier Tests <- AME2 frames and atomic epoch transitions
## -------------------------------------------------------------------------

import std/[strutils, unittest]

import ../../src/protocols/types
import ../../src/protocols/config
import ../../src/protocols/ame/types
import ../../src/protocols/ame/level1/exchange_paths
import ../../src/protocols/ame/level1/exchange_wire
import ../../src/protocols/ame/level1/suites
import ../../src/protocols/ame/level1/derivation
import ../../src/protocols/ame/level1/secret_stack
import ../../src/protocols/ame/level1/padding
import ../../src/protocols/ame/types
import ../../src/protocols/ame/level2/protection
import ../../src/protocols/fomke/types
import ../../src/protocols/fomke/level2/wire
import ../../src/protocols/fomke/level1/chain
import ../../src/protocols/ame/level2/framing
import ../../src/protocols/ame/level2/wire
import ../../src/protocols/ame/level1/path_triggers
import ../../src/protocols/dac/types
import ../../src/protocols/dac/level0/wire_helpers
import runePragmas

const
  exactKems: AmeKemAlgorithms = [akaFireSaber, akaX25519, akaFireSaber]

proc exactLayout(): AmeSuiteLayout =
  result = defaultAmeLayout(exactKems)

proc exactTier(L: AmeSuiteLayout, id: uint32, kem: uint8): AmeMaskTier {.role: configurator.} =
  result = initAmeMaskTier(L, id, initAmeTierMasks(kem,
    occupiedAmeMask(L.ciphers.length), occupiedAmeMask(L.macs.length),
    occupiedAmeMask(L.hashes.length), occupiedAmeMask(L.signatures.length),
    occupiedAmeMask(L.kdfs.length)))

proc exactAuth(role: AmeEndpointRole = aerInitiator): AmeAuthPackage =
  var
    layout: AmeSuiteLayout = exactLayout()
    tier: AmeMaskTier = exactTier(layout, 1'u32, 0b10000000'u8)
    state: AmeExchangeState = initAmeExchangeState(exactKems)
  applyAmeExchange(state, defaultAmeLayout(exactKems), initAmeExchangeRequest(exactKems, tier,
    0b10000000'u8),
    [@[byte 9, 8, 7, 6, 5, 4, 3, 2]])
  ## The role has to be settled before the session is built: the session
  ## starts its ratchet at once, and the role decides which lane it sends on.
  result = initAmeAuthPackage(layout, tier, state, endpointRole = role)

proc layeredAuth(role: AmeEndpointRole = aerInitiator): AmeAuthPackage =
  var
    layout: AmeSuiteLayout = initAmeSuiteLayout(exactKems,
      initAmeAlgorithms([acaXChaCha20, acaGimli]),
      initAmeAlgorithms([amaBlake3, amaGimli]),
      initAmeAlgorithms([ahaBlake3, ahaShake256]),
      initAmeAlgorithms([asaEd25519, asaFalcon512]),
      initAmeAlgorithms([akfaBlake3, akfaGimliXof]))
    tier: AmeMaskTier = initAmeMaskTier(layout, 1'u32,
      initAmeTierMasks(0b10000000'u8, 0b10000000'u8, 0b10000000'u8,
        0b10000000'u8, 0b10000000'u8, 0b10000000'u8))
    state: AmeExchangeState = initAmeExchangeState(layout.kems)
  applyAmeExchange(state, layout, initAmeExchangeRequest(layout.kems, tier,
    tier.masks[afKem]), [@[byte 9, 8, 7, 6]])
  result = initAmeAuthPackage(layout, tier, state, endpointRole = role)

proc paddedUpgradeSession(role: AmeEndpointRole = aerInitiator): AmeSession =
  ## Same as `exactUpgradeSession` but with block padding switched on, which
  ## is the only configuration that can catch a retiring epoch losing its
  ## own padding policy.
  var
    layout: AmeSuiteLayout = exactLayout()
    tier: AmeMaskTier = exactTier(layout, 1'u32, 0b10000000'u8)
    state: AmeExchangeState = initAmeExchangeState(exactKems)
    auth: AmeAuthPackage = default(AmeAuthPackage)
    target: AmeMaskTier = default(AmeMaskTier)
    path: AmeTierPath = default(AmeTierPath)
  applyAmeExchange(state, defaultAmeLayout(exactKems), initAmeExchangeRequest(exactKems, tier,
    0b10000000'u8), [@[byte 9, 8, 7, 6, 5, 4, 3, 2]])
  auth = initAmeAuthPackage(layout, tier, state, endpointRole = role,
    params = AmeRuntimeParams(authTagLen: aatl32, padding: apadBlock64))
  target = exactTier(layout, 2'u32, 0b11000000'u8)
  path = initAmeTierPath(layout, [tier, target])
  result = initAmeSession(auth, path, peerTrustRequired = false)

proc exactUpgradeSession(role: AmeEndpointRole = aerInitiator): AmeSession =
  var
    auth: AmeAuthPackage = exactAuth(role)
    target: AmeMaskTier = exactTier(auth.current.layout, 2'u32,
      0b11000000'u8)
    path: AmeTierPath = initAmeTierPath(auth.current.layout,
      [auth.current.tier, target])
  result = initAmeSession(auth, path, peerTrustRequired = false)

proc layeredUpgradeSession(role: AmeEndpointRole = aerInitiator): AmeSession =
  var
    auth: AmeAuthPackage = layeredAuth(role)
    layout: AmeSuiteLayout = auth.current.layout
    target: AmeMaskTier = initAmeMaskTier(layout, 2'u32,
      initAmeTierMasks(0b10000000'u8, 0b11000000'u8, 0b11000000'u8,
        0b11000000'u8, 0b11000000'u8, 0b11000000'u8))
    path: AmeTierPath = initAmeTierPath(layout, [auth.current.tier, target])
  result = initAmeSession(auth, path, peerTrustRequired = false)

proc installSignaturePeers(A, B: var AmeSession) {.role: actor.} =
  var
    aKeys = generateAmeSigningKeys(A.auth.current.layout,
      fullAmeMaskTier(A.auth.current.layout))
    bKeys = generateAmeSigningKeys(B.auth.current.layout,
      fullAmeMaskTier(B.auth.current.layout))
  A.auth.localSignatureSecretKeys = aKeys.secretKeys
  A.auth.peerSignaturePublicKeys = bKeys.publicKeys
  B.auth.localSignatureSecretKeys = bKeys.secretKeys
  B.auth.peerSignaturePublicKeys = aKeys.publicKeys

proc installLoopbackSignatures(S: var AmeSession) {.role: actor.} =
  var
    keys = generateAmeSigningKeys(S.auth.current.layout,
      fullAmeMaskTier(S.auth.current.layout))
  S.auth.localSignatureSecretKeys = keys.secretKeys
  S.auth.peerSignaturePublicKeys = keys.publicKeys

suite "AME mask-tier sessions":
  # {.testKind: tkIntegration.}
  test "TCP frame roundtrips under exact agreement":
    var
      sender: AmeSession = initAmeSession(exactAuth(aerInitiator),
        peerTrustRequired = false)
      receiver: AmeSession = initAmeSession(exactAuth(aerResponder),
        peerTrustRequired = false)
      payload: ByteSeq = @[byte 1, 2, 3, 4]
      frame: ByteSeq = @[]
      opened: Answer[AmePacket] = default(Answer[AmePacket])
    frame = sealAmeFrame(sender, acrTcp, payload)
    opened = openAmeFrame(receiver, acrTcp, frame)
    check opened.ok
    check opened.value.payload == payload
    check receiver.pending == 1

  # {.testKind: tkRegression.}
  test "directional keys reject reflected TCP and DAC frames":
    var
      sender: AmeSession = initAmeSession(exactAuth(aerInitiator),
        peerTrustRequired = false)
      receiver: AmeSession = initAmeSession(exactAuth(aerResponder),
        peerTrustRequired = false)
      tcpFrame: ByteSeq = @[]
      dacFrame: ByteSeq = @[]
      opened: Answer[AmePacket] = default(Answer[AmePacket])
    tcpFrame = sealAmeFrame(sender, acrTcp, @[byte 1, 2])
    opened = openAmeFrame(sender, acrTcp, tcpFrame)
    check not opened.ok
    check opened.err.startsWith("AME authentication failed")
    opened = openAmeFrame(receiver, acrTcp, tcpFrame)
    check opened.ok
    dacFrame = sealAmeFrame(sender, acrDac, @[byte 3, 4])
    opened = openAmeFrame(sender, acrDac, dacFrame)
    check not opened.ok
    check opened.err.startsWith("AME authentication failed")
    opened = openAmeFrame(receiver, acrDac, dacFrame)
    check opened.ok

  # {.testKind: tkUnit.}
  test "transcript salt and direction separate traffic keys":
    var
      auth0: AmeAuthPackage = exactAuth()
      auth1: AmeAuthPackage = exactAuth()
      context0: ByteSeq = @[]
      context1: ByteSeq = @[]
      key0: ByteSeq = @[]
      key1: ByteSeq = @[]
    auth0.current.transcriptSalt = @[byte 1, 2, 3]
    auth1.current.transcriptSalt = @[byte 1, 2, 4]
    context0 = ameEpochKeyContext(auth0.current, auth0.sessionId,
      atdInitiatorToResponder)
    context1 = ameEpochKeyContext(auth1.current, auth1.sessionId,
      atdInitiatorToResponder)
    key0 = deriveAmeMasterKey(auth0.current.exchange, auth0.current.layout,
      auth0.current.tier, context = context0)
    key1 = deriveAmeMasterKey(auth1.current.exchange, auth1.current.layout,
      auth1.current.tier, context = context1)
    check key0 != key1
    context1 = ameEpochKeyContext(auth0.current, auth0.sessionId,
      atdResponderToInitiator)
    key1 = deriveAmeMasterKey(auth0.current.exchange, auth0.current.layout,
      auth0.current.tier, context = context1)
    check key0 != key1

  # {.testKind: tkIntegration.}
  test "DAC frame roundtrips and binds carrier metadata":
    var
      sender: AmeSession = initAmeSession(exactAuth(aerInitiator),
        peerTrustRequired = false)
      receiver: AmeSession = initAmeSession(exactAuth(aerResponder),
        peerTrustRequired = false)
      payload: ByteSeq = @[byte 5, 6, 7]
      frame: ByteSeq = @[]
      opened: Answer[AmePacket] = default(Answer[AmePacket])
    frame = sealAmeFrame(sender, acrDac, payload)
    opened = openAmeFrame(receiver, acrDac, frame)
    check opened.ok
    check opened.value.payload == payload
    frame[^1] = frame[^1] xor 1'u8
    receiver = initAmeSession(exactAuth(aerResponder), peerTrustRequired = false)
    opened = openAmeFrame(receiver, acrDac, frame)
    check not opened.ok

  # {.testKind: tkUnit.}
  test "a DAC datagram is exactly one AME frame, with no outer header":
    var
      sender: AmeSession = initAmeSession(exactAuth(aerInitiator),
        peerTrustRequired = false)
      receiver: AmeSession = initAmeSession(exactAuth(aerResponder),
        peerTrustRequired = false)
      frame: ByteSeq = @[]
      decoded: AmeDecodedFrame = default(AmeDecodedFrame)
      opened: Answer[AmePacket] = default(Answer[AmePacket])
    frame = sealAmeFrame(sender, acrDac, @[byte 5, 6, 7])
    decoded = decodeAmeFrame(frame)
    check decoded.header.sessionId == sender.sessionId
    check decoded.header.laneId == sender.laneId
    check frame.len == ameFrameHeaderLen + decoded.payload.len
    ## The datagram starts with the AME magic and nothing else. This used to
    ## check that it was NOT also a bare DAC1 frame, back when that framing
    ## existed and a datagram could plausibly have been either. There is only
    ## one framing now, so the check is that it is the right one.
    check @(frame[0 ..< 3]) == @ameMagic
    opened = openAmeFrame(receiver, acrDac, frame)
    check opened.ok
    check opened.value.payload == @[byte 5, 6, 7]

  # {.testKind: tkRegression.}
  test "the epoch lives in the FOMKE envelope and tampering is caught":
    var
      sender: AmeSession = initAmeSession(exactAuth(aerInitiator),
        peerTrustRequired = false)
      receiver: AmeSession = initAmeSession(exactAuth(aerResponder),
        peerTrustRequired = false)
      frame: ByteSeq = @[]
      body: FomkeMessage = default(FomkeMessage)
      opened: Answer[AmePacket] = default(Answer[AmePacket])
    frame = sealAmeFrame(sender, acrDac, @[byte 5, 6, 7])
    body = decodeFomkeMessage(decodeAmeFrame(frame).payload, sender.fomke.tagLen)
    check body.epoch == sender.fomke.epoch
    check body.senderLane == flLane1
    ## No nonce on the wire and no nonce-length field: both sides derive the
    ## nonce from the same ratchet step, so the envelope is header, tag,
    ## ciphertext and nothing else.
    check frame.len == ameFrameHeaderLen + fomkeHeaderLen +
      int(ord(body.tagLen)) + 3
    frame[24] = frame[24] xor 0x01'u8
    opened = openAmeFrame(receiver, acrDac, frame)
    check not opened.ok

  # {.testKind: tkEdgeCase.}
  test "an epoch past 65535 now rides DAC, which the old u16 field refused":
    var
      sender: AmeSession = initAmeSession(exactAuth(aerInitiator),
        peerTrustRequired = false)
      receiver: AmeSession = initAmeSession(exactAuth(aerResponder),
        peerTrustRequired = false)
      frame: ByteSeq = @[]
      opened: Answer[AmePacket] = default(Answer[AmePacket])
    sender.auth.current.epochId = uint32(high(uint16)) + 7'u32
    receiver.auth.current.epochId = sender.auth.current.epochId
    frame = sealAmeFrame(sender, acrDac, @[byte 5])
    opened = openAmeFrame(receiver, acrDac, frame)
    check opened.ok
    check opened.value.payload == @[byte 5]

  # {.testKind: tkUnit.}
  test "a payload past 65535 needs no widened framing on any path lane":
    var
      lanes: seq[DacPathLane] = @[dplSuperCleanPath, dplCleanPath, dplThinPath]
      payload: ByteSeq = newSeq[byte](70_000)
      sender: AmeSession = default(AmeSession)
      receiver: AmeSession = default(AmeSession)
      frame: ByteSeq = @[]
      opened: Answer[AmePacket] = default(Answer[AmePacket])
      i: int = 0
    payload[0] = 1'u8
    payload[^1] = 2'u8
    while i < lanes.len:
      sender = initAmeSession(exactAuth(aerInitiator), pathLane = lanes[i],
        peerTrustRequired = false)
      receiver = initAmeSession(exactAuth(aerResponder), pathLane = lanes[i],
        peerTrustRequired = false)
      frame = sealAmeFrame(sender, acrDac, payload)
      check frame.len == ameFrameHeaderLen +
        decodeAmeFrame(frame).payload.len
      opened = openAmeFrame(receiver, acrDac, frame)
      check opened.ok
      check opened.value.payload == payload
      i = i + 1

  # {.testKind: tkUnit.}
  test "a DAC control message round-trips with its kind authenticated":
    var
      sender: AmeSession = initAmeSession(exactAuth(aerInitiator),
        peerTrustRequired = false)
      receiver: AmeSession = initAmeSession(exactAuth(aerResponder),
        peerTrustRequired = false)
      body: ByteSeq = @[byte 9, 8, 7, 6]
      frame: ByteSeq = @[]
      got: AmeDacControlOpen = default(AmeDacControlOpen)
    frame = sealAmeDacControl(sender, dmkAckRange, body)
    got = openAmeDacControl(receiver, frame)
    check got.ok
    check got.kind == dmkAckRange
    check got.body == body

  # {.testKind: tkUnit.}
  test "the DAC kind is inside the ciphertext, not readable on the wire":
    var
      sender: AmeSession = initAmeSession(exactAuth(aerInitiator),
        peerTrustRequired = false)
      ack: ByteSeq = @[]
      hint: ByteSeq = @[]
      body: ByteSeq = @[byte 1, 2, 3, 4]
    ack = sealAmeDacControl(sender, dmkAckRange, body)
    hint = sealAmeDacControl(sender, dmkRepairHint, body)
    check ack.len == hint.len
    check decodeAmeFrame(ack).header.packetKind == ampkDacControl
    check decodeAmeFrame(hint).header.packetKind == ampkDacControl

  # {.testKind: tkRegression.}
  test "a forged or altered DAC control message is refused":
    var
      sender: AmeSession = initAmeSession(exactAuth(aerInitiator),
        peerTrustRequired = false)
      receiver: AmeSession = initAmeSession(exactAuth(aerResponder),
        peerTrustRequired = false)
      frame: ByteSeq = @[]
      tampered: ByteSeq = @[]
      got: AmeDacControlOpen = default(AmeDacControlOpen)
      i: int = 0
    frame = sealAmeDacControl(sender, dmkAckRange, @[byte 1, 2, 3, 4])
    while i < frame.len:
      tampered = frame
      tampered[i] = tampered[i] xor 0x01'u8
      got = openAmeDacControl(receiver, tampered)
      check not got.ok
      i = i + 1

  # {.testKind: tkEdgeCase.}
  test "an unknown DAC kind is refused after authentication, not dispatched":
    var
      sender: AmeSession = initAmeSession(exactAuth(aerInitiator),
        peerTrustRequired = false)
    expect ValueError:
      discard sealAmeDacControl(sender, dmkUnknown, @[byte 1])

  # {.testKind: tkRegression.}
  test "a replayed DAC control message is refused":
    var
      sender: AmeSession = initAmeSession(exactAuth(aerInitiator),
        peerTrustRequired = false)
      receiver: AmeSession = initAmeSession(exactAuth(aerResponder),
        peerTrustRequired = false)
      frame: ByteSeq = @[]
    frame = sealAmeDacControl(sender, dmkPackageCommit, @[byte 4, 5])
    check openAmeDacControl(receiver, frame).ok
    check not openAmeDacControl(receiver, frame).ok

  # {.testKind: tkRegression, covers: "openAmeFrame", pins: "live traffic erased the epoch a stored package needs".}
  test "live traffic does not expire the retiring epoch":
    ## The retiring epoch is what opens a SEALED PACKAGE stored before the
    ## last rotation. A package has no ratchet, no sequence, and no sender
    ## waiting to send it again, so losing those keys loses the bytes -- and
    ## says so only as a plain "authentication failed".
    ##
    ## It used to be erased after a hundred RECEIVED FRAMES. That counted
    ## ordinary live traffic and then switched off something live traffic has
    ## nothing to do with, so a busy session destroyed a stored package's keys
    ## within a second while an idle one kept them for days. A hundred and
    ## fifty frames here is past that old threshold on purpose.
    var
      sender: AmeSession = initAmeSession(exactAuth(aerInitiator),
        peerTrustRequired = false)
      receiver: AmeSession = initAmeSession(exactAuth(aerResponder),
        peerTrustRequired = false)
      frame: ByteSeq = @[]
      opened: Answer[AmePacket] = default(Answer[AmePacket])
      i: int = 0
    receiver.auth.retiring = receiver.auth.current
    receiver.auth.current.epochId = receiver.auth.current.epochId + 1'u32
    while i < 150:
      frame = sealAmeFrame(sender, acrTcp, @[byte 3, 2, 1])
      opened = openAmeFrame(receiver, acrTcp, frame)
      check opened.ok
      i = i + 1
    check receiver.auth.retiring.epochId == 1'u32

  # {.testKind: tkUnit.}
  test "only successful transfer accounting emits data trigger":
    var
      connection: AmeSession = initAmeSession(exactAuth(),
        peerTrustRequired = false)
      layout: AmeSuiteLayout = connection.auth.current.layout
      tier2: AmeMaskTier = exactTier(layout, 2'u32, 0b11000000'u8)
      path: AmeTierPath = initAmeTierPath(layout,
        [connection.auth.current.tier, tier2])
      step: AmeTierStep = default(AmeTierStep)
    connection = initAmeSession(connection.auth, path,
      peerTrustRequired = false)
    connection.path.setTrigger(1, 200'u64)
    step = connection.recordTransferredBytes(199'u64 * ameBytesPerMiB)
    check not step.available
    step = connection.recordTransferredBytes(1'u64 * ameBytesPerMiB)
    ## Slot 1 because the tier adds it, slot 0 because it was already on: a
    ## triggered rotation re-exchanges what was established, so every stack it
    ## touches goes one deeper.
    check step.exchangeMask == 0b11000000'u8

  # {.testKind: tkRegression, covers: "cloneEpoch", pins: "a retiring epoch kept no padding policy of its own".}
  test "a retiring epoch keeps the padding policy it was used with":
    ## `cloneEpoch` copied five fields and left `params` at its default, so a
    ## retiring epoch always answered `apadNone`. `openAmeSecurePackage` asks
    ## the retiring epoch for the policy to strip a package stored before the
    ## rotation, so with `apadBlock64` on that read was simply wrong.
    ##
    ## Driven through `rotateAmeTier`, which is the public entry point that
    ## performs the clone.
    var
      client: AmeSession = paddedUpgradeSession(aerInitiator)
      server: AmeSession = paddedUpgradeSession(aerResponder)
      target: AmeMaskTier = exactTier(client.auth.current.layout, 2'u32,
        0b11000000'u8)
      request: AmeExchangeRequest = initAmeExchangeRequest(exactKems,
        target, 0b01000000'u8)
    installSignaturePeers(client, server)
    rotateAmeTier(client, request,
      [@[byte 3, 1, 4, 1, 5, 9, 2, 6]], @[byte 7, 7, 7, 7])
    check client.auth.current.epochId == 2'u32
    ## `current` takes its params from the request, so it is the RETIRING
    ## epoch that must have carried the old ones across the clone.
    check client.auth.retiring.params.padding == apadBlock64
    check client.auth.retiring.params.authTagLen == aatl32

  # {.testKind: tkUnit.}
  test "authenticated TCP exchange commits only after epoch-ready":
    var
      client: AmeSession = exactUpgradeSession(aerInitiator)
      server: AmeSession = exactUpgradeSession(aerResponder)
      target: AmeMaskTier = exactTier(client.auth.current.layout, 2'u32,
        0b11000000'u8)
      request: AmeExchangeRequest = initAmeExchangeRequest(exactKems,
        target, 0b01000000'u8)
      offerFrame: ByteSeq = @[]
      replyFrame: ByteSeq = @[]
      readyFrame: ByteSeq = @[]
    installSignaturePeers(client, server)
    offerFrame = beginAmeExchangeFrame(client, acrTcp, request)
    replyFrame = answerAmeExchangeFrame(server, acrTcp, offerFrame)
    check server.auth.current.epochId == 1'u32
    check server.pendingIncoming.active
    readyFrame = finishAmeExchangeFrame(client, acrTcp, replyFrame)
    check client.auth.current.epochId == 2'u32
    check client.auth.current.tier.tierId == 2'u32
    check client.auth.current.transcriptSalt ==
      server.pendingIncoming.candidate.transcriptSalt
    check server.auth.current.epochId == 1'u32
    confirmAmeExchangeFrame(server, acrTcp, readyFrame)
    check server.auth.current.epochId == 2'u32
    check server.auth.current.tier.masks[afKem] == 0b11000000'u8
    check client.auth.current.exchange.stackedSecrets[1] ==
      server.auth.current.exchange.stackedSecrets[1]
    check client.auth.current.transcriptSalt == server.auth.current.transcriptSalt

  # {.testKind: tkUnit.}
  test "the ratchet direction follows the endpoint role, with no way to differ":
    var
      initiator: AmeSession = initAmeSession(exactAuth(aerInitiator),
        peerTrustRequired = false)
      responder: AmeSession = initAmeSession(exactAuth(aerResponder),
        peerTrustRequired = false)
    ## There is no separate switch to get wrong. The session reads the role
    ## off its own auth package when it starts the ratchet, so the two can
    ## never disagree.
    check initiator.fomke.role == frInitiator
    check responder.fomke.role == frResponder
    check outboundFomkeLane(initiator.fomke.role) == flLane1
    check outboundFomkeLane(responder.fomke.role) == flLane2

  # {.testKind: tkFuzz.}
  test "candidate rekey does not mutate the current epoch":
    var
      client: AmeSession = initAmeSession(exactAuth(aerInitiator),
        peerTrustRequired = false)
      server: AmeSession = initAmeSession(exactAuth(aerResponder),
        peerTrustRequired = false)
      target: AmeMaskTier = client.auth.current.tier
      request: AmeExchangeRequest = initAmeExchangeRequest(exactKems,
        target, 0b10000000'u8)
      before: ByteSeq = server.auth.current.exchange.stackedSecrets[0] & @[]
      offerFrame: ByteSeq = @[]
      replyFrame: ByteSeq = @[]
    installSignaturePeers(client, server)
    offerFrame = beginAmeExchangeFrame(client, acrTcp, request)
    replyFrame = answerAmeExchangeFrame(server, acrTcp, offerFrame)
    check server.auth.current.exchange.stackedSecrets[0] == before
    check server.pendingIncoming.candidate.exchange.stackedSecrets[0] != before
    discard finishAmeExchangeFrame(client, acrTcp, replyFrame)

  # {.testKind: tkFuzz.}
  test "receiver rejects either KEM offer signature before candidate mutation":
    var
      client: AmeSession = exactUpgradeSession(aerInitiator)
      server: AmeSession = exactUpgradeSession(aerResponder)
      target: AmeMaskTier = exactTier(client.auth.current.layout, 2'u32,
        0b11000000'u8)
      request: AmeExchangeRequest = initAmeExchangeRequest(exactKems,
        target, 0b01000000'u8, AmeRuntimeParams(authTagLen: aatl32),
        aepSignatures)
      offer: AmeExchangeOffer = default(AmeExchangeOffer)
      before: ByteSeq = server.auth.current.exchange.stackedSecrets[0] & @[]
    installSignaturePeers(client, server)
    offer = beginAmeSessionExchange(client, request)
    check offer.signatures.len == 2
    offer.signatures[1][0] = offer.signatures[1][0] xor 1'u8
    expect ValueError:
      discard answerAmeSessionExchange(server, offer)
    check not server.pendingIncoming.active
    check server.auth.current.epochId == 1'u32
    check server.auth.current.exchange.stackedSecrets[0] == before

  # {.testKind: tkEdgeCase.}
  test "initiator rejects KEM reply signature before epoch rotation":
    var
      client: AmeSession = exactUpgradeSession(aerInitiator)
      server: AmeSession = exactUpgradeSession(aerResponder)
      target: AmeMaskTier = exactTier(client.auth.current.layout, 2'u32,
        0b11000000'u8)
      request: AmeExchangeRequest = initAmeExchangeRequest(exactKems,
        target, 0b01000000'u8, AmeRuntimeParams(authTagLen: aatl32),
        aepSignatures)
      offer: AmeExchangeOffer = default(AmeExchangeOffer)
      reply: AmeExchangeReply = default(AmeExchangeReply)
    installSignaturePeers(client, server)
    offer = beginAmeSessionExchange(client, request)
    reply = answerAmeSessionExchange(server, offer)
    check reply.signatures.len == 2
    reply.signatures[0][0] = reply.signatures[0][0] xor 1'u8
    expect ValueError:
      finishAmeSessionExchange(client, reply)
    check client.auth.current.epochId == 1'u32
    check client.pendingExchange.active

  # {.testKind: tkEdgeCase, covers: "exchangeSubjectProved".}
  test "a frame-proved offer carrying a proof is rejected before candidate mutation":
    ## The default proof is the frame tag: the offer itself carries nothing.
    var
      client: AmeSession = exactUpgradeSession(aerInitiator)
      server: AmeSession = exactUpgradeSession(aerResponder)
      target: AmeMaskTier = exactTier(client.auth.current.layout, 2'u32,
        0b11000000'u8)
      request: AmeExchangeRequest = initAmeExchangeRequest(exactKems,
        target, 0b01000000'u8)
      offer: AmeExchangeOffer = default(AmeExchangeOffer)
    offer = beginAmeSessionExchange(client, request)
    check offer.signatures.len == 0
    offer.signatures = @[newSeq[byte](32)]
    expect ValueError:
      discard answerAmeSessionExchange(server, offer)
    check not server.pendingIncoming.active
    check server.auth.current.epochId == 1'u32

  # {.testKind: tkEdgeCase.}
  test "tier paths reject backward transitions":
    var
      connection: AmeSession = exactUpgradeSession()
      first: AmeMaskTier = connection.auth.current.tier
      second: AmeMaskTier = exactTier(connection.auth.current.layout, 2'u32,
        0b11000000'u8)
    setCurrentAmeTier(connection.path, second)
    connection.auth.current.tier = second
    expect ValueError:
      discard requestAmeTier(connection, first.tierId)

  # {.testKind: tkUnit.}
  test "transition authorization retains current signature slots":
    var
      layout: AmeSuiteLayout = layeredAuth().current.layout
      current: AmeMaskTier = initAmeMaskTier(layout, 1'u32,
        initAmeTierMasks(0b10000000'u8, 0b10000000'u8, 0b10000000'u8,
          0b10000000'u8, 0b11000000'u8, 0b10000000'u8))
      target: AmeMaskTier = initAmeMaskTier(layout, 2'u32,
        initAmeTierMasks(0b10000000'u8, 0b10000000'u8, 0b10000000'u8,
          0b10000000'u8, 0b10000000'u8, 0b10000000'u8))
      authorization: AmeMaskTier = transitionAmeSignatureTier(layout,
        current, target)
    check authorization.tierId == target.tierId
    check authorization.masks[afSignature] == 0b11000000'u8

  # {.testKind: tkEdgeCase.}
  test "any valid selection may be requested; only the minimum refuses one":
    ## The tier path schedules automatic steps; it no longer limits what
    ## either side may ask for. Layout [FireSaber, FireSaber, X25519] in
    ## wire-id order: 0b11000000 keeps both FireSabers (2 post-quantum KEMs).
    var
      connection: AmeSession = initAmeSession(exactAuth(),
        peerTrustRequired = false)
      target: AmeMaskTier = exactTier(connection.auth.current.layout, 2'u32,
        0b11000000'u8)
      request: AmeExchangeRequest = initAmeExchangeRequest(exactKems,
        target, 0b01000000'u8)
      saved: BifrostConfig = currentBifrostConfig()
      strict: BifrostConfig = currentBifrostConfig()
    installLoopbackSignatures(connection)
    strict.ameMinPqKems = 3
    applyBifrostConfig(strict)
    expect ValueError:
      discard beginAmeSessionExchange(connection, request)
    applyBifrostConfig(saved)
    discard beginAmeSessionExchange(connection, request)
    check connection.pendingExchange.active

  # {.testKind: tkUnit.}
  test "non-KEM masks rotate atomically without replacing KEM secrets":
    var
      client: AmeSession = layeredUpgradeSession(aerInitiator)
      server: AmeSession = layeredUpgradeSession(aerResponder)
      layout: AmeSuiteLayout = client.auth.current.layout
      target: AmeMaskTier = initAmeMaskTier(layout, 2'u32,
        initAmeTierMasks(0b10000000'u8, 0b11000000'u8, 0b11000000'u8,
          0b11000000'u8, 0b11000000'u8, 0b11000000'u8))
      request: AmeExchangeRequest = initAmeExchangeRequest(layout.kems,
        target, 0'u8)
      secret: ByteSeq = client.auth.current.exchange.stackedSecrets[0] & @[]
      offerFrame: ByteSeq = @[]
      replyFrame: ByteSeq = @[]
      readyFrame: ByteSeq = default(ByteSeq)
    installSignaturePeers(client, server)
    offerFrame = beginAmeExchangeFrame(client, acrTcp, request)
    replyFrame = answerAmeExchangeFrame(server, acrTcp, offerFrame)
    check server.auth.current.tier.tierId == 1'u32
    check server.pendingIncoming.candidate.tier.tierId == 2'u32
    readyFrame = finishAmeExchangeFrame(client, acrTcp, replyFrame)
    check client.auth.current.tier.masks[afCipher] == 0b11000000'u8
    check client.auth.current.exchange.stackedSecrets[0] == secret
    check server.auth.current.tier.tierId == 1'u32
    confirmAmeExchangeFrame(server, acrTcp, readyFrame)
    check server.auth.current.tier.masks[afKdf] == 0b11000000'u8
    check server.auth.current.exchange.stackedSecrets[0] == secret
    check client.fomke.epoch == 2'u32
    check server.fomke.epoch == 2'u32

  # {.testKind: tkRegression.}
  test "authenticated DAC exchange rejects tampering and replay":
    var
      client: AmeSession = exactUpgradeSession(aerInitiator)
      server: AmeSession = exactUpgradeSession(aerResponder)
      target: AmeMaskTier = exactTier(client.auth.current.layout, 2'u32,
        0b11000000'u8)
      request: AmeExchangeRequest = initAmeExchangeRequest(exactKems,
        target, 0b01000000'u8)
      offerFrame: ByteSeq = @[]
      tampered: ByteSeq = @[]
      replyFrame: ByteSeq = @[]
      readyFrame: ByteSeq = @[]
    installSignaturePeers(client, server)
    offerFrame = beginAmeExchangeFrame(client, acrDac, request)
    tampered = offerFrame
    tampered[^1] = tampered[^1] xor 1'u8
    expect ValueError:
      discard answerAmeExchangeFrame(server, acrDac, tampered)
    replyFrame = answerAmeExchangeFrame(server, acrDac, offerFrame)
    expect ValueError:
      discard answerAmeExchangeFrame(server, acrDac, offerFrame)
    readyFrame = finishAmeExchangeFrame(client, acrDac, replyFrame)
    confirmAmeExchangeFrame(server, acrDac, readyFrame)
    check client.auth.current.epochId == server.auth.current.epochId

  # {.testKind: tkUnit.}
  test "DAC exchange control frames bind the embedded epoch":
    var
      client: AmeSession = exactUpgradeSession(aerInitiator)
      server: AmeSession = exactUpgradeSession(aerResponder)
      target: AmeMaskTier = exactTier(client.auth.current.layout, 2'u32,
        0b11000000'u8)
      request: AmeExchangeRequest = initAmeExchangeRequest(exactKems,
        target, 0b01000000'u8)
      offerFrame: ByteSeq = @[]
    installSignaturePeers(client, server)
    offerFrame = beginAmeExchangeFrame(client, acrDac, request)
    offerFrame[19] = offerFrame[19] xor 0x01'u8
    expect ValueError:
      discard answerAmeExchangeFrame(server, acrDac, offerFrame)

  # {.testKind: tkUnit.}
  test "cancelled trigger exchange returns its mask to due":
    var
      connection: AmeSession = initAmeSession(exactAuth(),
        peerTrustRequired = false)
      layout: AmeSuiteLayout = connection.auth.current.layout
      tier2: AmeMaskTier = exactTier(layout, 2'u32, 0b11000000'u8)
      path: AmeTierPath = initAmeTierPath(layout,
        [connection.auth.current.tier, tier2])
      step: AmeTierStep = default(AmeTierStep)
    connection = initAmeSession(connection.auth, path,
      peerTrustRequired = false)
    connection.path.setTrigger(1, 1'u64)
    step = connection.recordTransferredBytes(ameBytesPerMiB)
    installLoopbackSignatures(connection)
    discard beginAmeSessionExchange(connection, step.request)
    check connection.path.inFlightTierId == 2'u32
    cancelAmeSessionExchange(connection)
    check connection.path.inFlightTierId == 0'u32
    check connection.path.dueMask == 0b01000000'u8
    check not connection.pendingExchange.active

  # {.testKind: tkEdgeCase.}
  test "DAC accepts bounded out-of-order frames and rejects duplicates":
    var
      sender: AmeSession = initAmeSession(exactAuth(aerInitiator),
        peerTrustRequired = false)
      receiver: AmeSession = initAmeSession(exactAuth(aerResponder),
        peerTrustRequired = false)
      first: ByteSeq = @[]
      second: ByteSeq = @[]
      opened: Answer[AmePacket] = default(Answer[AmePacket])
    first = sealAmeFrame(sender, acrDac, @[byte 1])
    second = sealAmeFrame(sender, acrDac, @[byte 2])
    opened = openAmeFrame(receiver, acrDac, second)
    check opened.ok
    opened = openAmeFrame(receiver, acrDac, first)
    check opened.ok
    opened = openAmeFrame(receiver, acrDac, first)
    check not opened.ok
    ## The ratchet catches this before the header's replay window is even
    ## consulted: the one-time key for that position was destroyed when the
    ## frame was first opened, so there is nothing left to open it with.
    check opened.err.startsWith("AME authentication failed")

  # {.testKind: tkEdgeCase.}
  test "envelope and sequence limits fail closed":
    var
      connection: AmeSession = initAmeSession(exactAuth(),
        peerTrustRequired = false)
      envelope: ByteSeq = @[]
      decoded: FomkeMessage = default(FomkeMessage)
      i: int = 0
    ## The envelope used to carry a ciphertext length, and this test used to
    ## check that a header claiming eight megabytes on a short datagram was
    ## refused rather than believed. That field is gone, and with it the
    ## whole class of lie: the ciphertext is whatever actually arrived after
    ## the tag, so a short datagram can only ever produce a short ciphertext.
    ## Thirteen header bytes, a 32-byte tag, and two bytes of ciphertext.
    while i < fomkeHeaderLen + 32 + 2:
      envelope.add(if i == 0: 1'u8 elif i == 12: 1'u8 else: 0'u8)
      i = i + 1
    decoded = decodeFomkeMessage(envelope, aatl32)
    check decoded.ciphertext.len == 2
    ## Under the header-plus-tag floor there is nothing to authenticate, and
    ## the decoder stops rather than reading past the end.
    envelope.setLen(fomkeHeaderLen + 31)
    expect ValueError:
      discard decodeFomkeMessage(envelope, aatl32)
    connection.nextAmeSequence = high(uint32)
    expect ValueError:
      discard sealAmeFrame(connection, acrTcp, @[byte 1])

  # {.testKind: tkEdgeCase.}
  test "trigger threshold multiplication rejects overflow":
    var
      path: AmeTierPath = exactKems.ameInitTierPath()
    expect ValueError:
      path.setTrigger(1, high(uint64))

  # {.testKind: tkUnit.}
  test "simultaneous rekey converges instead of splitting the epoch":
    var
      A: AmeSession = exactUpgradeSession(aerInitiator)
      B: AmeSession = exactUpgradeSession(aerResponder)
      target: AmeMaskTier = exactTier(A.auth.current.layout, 2'u32,
        0b11000000'u8)
      request: AmeExchangeRequest = default(AmeExchangeRequest)
      offerA: AmeExchangeOffer = default(AmeExchangeOffer)
      offerB: AmeExchangeOffer = default(AmeExchangeOffer)
      replyB: AmeExchangeReply = default(AmeExchangeReply)
      commit: FomkeUpgradeCommit = default(FomkeUpgradeCommit)
    installSignaturePeers(A, B)
    request = initAmeExchangeRequest(A.auth.current.layout.kems, target,
      0b01000000'u8)
    # both endpoints trip their transfer trigger at the same time
    offerA = beginAmeSessionExchange(A, request)
    offerB = beginAmeSessionExchange(B, request)
    # the responder yields its own exchange and answers the initiator
    replyB = answerAmeSessionExchange(B, offerA)
    # the responder stages its ratchet upgrade after it has sent the reply,
    # so both endpoints stage at the same lane positions
    stageAmeSessionFomkeUpgrade(B)
    check not B.pendingExchange.active
    # the initiator keeps its own exchange and refuses the responder's offer
    expect ValueError:
      discard answerAmeSessionExchange(A, offerB)
    finishAmeSessionExchange(A, replyB)
    commit = A.fomke.pending.commit
    confirmFomkeUpgrade(A.fomke, commit)
    confirmAmeSessionExchange(B, offerA.requestId,
      B.pendingIncoming.candidate.epochId, target, commit)
    # both derived the same ratchet root, independently
    check A.fomke.epoch == B.fomke.epoch
    check A.fomke.lane1.chainKey == B.fomke.lane1.chainKey
    # both land on one epoch built from one set of KEM secrets
    check A.auth.current.epochId == B.auth.current.epochId
    check A.auth.current.exchange.stackedSecrets[1] ==
      B.auth.current.exchange.stackedSecrets[1]

  # {.testKind: tkEdgeCase.}
  test "outgoing exchange is refused while a candidate epoch is pending":
    var
      A: AmeSession = exactUpgradeSession(aerInitiator)
      B: AmeSession = exactUpgradeSession(aerResponder)
      target: AmeMaskTier = exactTier(A.auth.current.layout, 2'u32,
        0b11000000'u8)
      request: AmeExchangeRequest = default(AmeExchangeRequest)
      offer: AmeExchangeOffer = default(AmeExchangeOffer)
    installSignaturePeers(A, B)
    request = initAmeExchangeRequest(A.auth.current.layout.kems, target,
      0b01000000'u8)
    offer = beginAmeSessionExchange(A, request)
    discard answerAmeSessionExchange(B, offer)
    check B.pendingIncoming.active
    expect ValueError:
      discard beginAmeSessionExchange(B, request)

  # {.testKind: tkEdgeCase.}
  test "truncated authentication tags are rejected outright":
    var
      auth: AmeAuthPackage = exactAuth()
      sealed = protectAmeMessage(auth.current.layout, auth.current.tier,
        auth.current.exchange, @[byte 1, 2, 3, 4])
      forged: AmeProtectedMessage = default(AmeProtectedMessage)
      accepted: int = 0
      i: int = 0
    forged.payload = sealed.message.payload
    while i < 256:
      forged.authTag = @[uint8(i)]
      if openAmeMessage(auth.current.layout, auth.current.tier,
          auth.current.exchange, sealed.nonce, forged).ok:
        accepted = accepted + 1
      i = i + 1
    check accepted == 0
    # the full-length tag still opens
    check openAmeMessage(auth.current.layout, auth.current.tier,
      auth.current.exchange, sealed.nonce, sealed.message).ok

proc paddedAuth(role: AmeEndpointRole = aerInitiator): AmeAuthPackage =
  ## The same epoch as `exactAuth`, with payload padding switched on. Both
  ## endpoints have to be built this way: the policy is part of the epoch,
  ## and a session that disagrees about it refuses the frame rather than
  ## guessing what the bytes at the end were.
  var
    layout: AmeSuiteLayout = exactLayout()
    tier: AmeMaskTier = exactTier(layout, 1'u32, 0b10000000'u8)
    state: AmeExchangeState = initAmeExchangeState(exactKems)
  applyAmeExchange(state, defaultAmeLayout(exactKems), initAmeExchangeRequest(exactKems, tier,
    0b10000000'u8),
    [@[byte 9, 8, 7, 6, 5, 4, 3, 2]])
  result = initAmeAuthPackage(layout, tier, state, endpointRole = role,
    params = AmeRuntimeParams(authTagLen: aatl32, padding: apadBlock64))

suite "AME payload padding":
  # {.testKind: tkUnit.}
  test "padding rounds up to whole blocks and always adds filler":
    check amePaddedLen(0, apadBlock64) == 64
    check amePaddedLen(1, apadBlock64) == 64
    check amePaddedLen(63, apadBlock64) == 64
    ## A plaintext that already fills a block still gets a whole block of
    ## filler. Without that there would be no last byte to state the count.
    check amePaddedLen(64, apadBlock64) == 128
    check amePaddedLen(65, apadBlock64) == 128
    check amePaddedLen(4096, apadBlock64) == 4160
    check amePaddedLen(17, apadNone) == 17

  # {.testKind: tkIntegration.}
  test "every plaintext length survives the round trip":
    var
      lengths: array[8, int] = [0, 1, 2, 63, 64, 65, 127, 300]
      plaintext: ByteSeq = @[]
      padded: ByteSeq = @[]
      i: int = 0
      j: int = 0
    while i < lengths.len:
      plaintext = newSeq[byte](lengths[i])
      j = 0
      while j < plaintext.len:
        plaintext[j] = uint8((j * 7 + 3) and 0xff)
        j = j + 1
      padded = padAmeMessage(plaintext, apadBlock64)
      check padded.len mod 64 == 0
      check padded.len > plaintext.len
      check padded.len - plaintext.len <= 64
      check unpadAmeMessage(padded, apadBlock64) == plaintext
      i = i + 1

  # {.testKind: tkUnit.}
  test "different lengths in one block become the same length":
    ## This is the whole point. Five bytes and fifty bytes are the same size
    ## on the wire, so the size stops saying which one went past.
    check padAmeMessage(newSeq[byte](5), apadBlock64).len ==
      padAmeMessage(newSeq[byte](50), apadBlock64).len

  # {.testKind: tkEdgeCase.}
  test "malformed padding is refused rather than trimmed":
    var
      body: ByteSeq = padAmeMessage(@[byte 1, 2, 3], apadBlock64)
      broken: ByteSeq = @[]
    ## Not a whole number of blocks.
    expect ValueError:
      discard unpadAmeMessage(@[byte 1, 2, 3], apadBlock64)
    ## An empty buffer has no length byte to read.
    expect ValueError:
      discard unpadAmeMessage(@[], apadBlock64)
    ## A filler count of zero, and one past the block size.
    broken = body
    broken[broken.len - 1] = 0'u8
    expect ValueError:
      discard unpadAmeMessage(broken, apadBlock64)
    broken = body
    broken[broken.len - 1] = 65'u8
    expect ValueError:
      discard unpadAmeMessage(broken, apadBlock64)
    ## Filler that is not zero. Nothing can be smuggled in the space that
    ## gets discarded.
    broken = body
    broken[10] = 1'u8
    expect ValueError:
      discard unpadAmeMessage(broken, apadBlock64)

  # {.testKind: tkUnit.}
  test "only the two defined policy bytes decode":
    check amePaddingPolicyFromId(0'u8) == apadNone
    check amePaddingPolicyFromId(64'u8) == apadBlock64
    expect ValueError:
      discard amePaddingPolicyFromId(32'u8)
    expect ValueError:
      discard amePaddingPolicyFromId(255'u8)

  # {.testKind: tkUnit.}
  test "a padded session hides the payload length in the frame":
    var
      sender: AmeSession = initAmeSession(paddedAuth(aerInitiator),
        peerTrustRequired = false)
      receiver: AmeSession = initAmeSession(paddedAuth(aerResponder),
        peerTrustRequired = false)
      short: ByteSeq = sealAmeFrame(sender, acrTcp, @[byte 1])
      longer: ByteSeq = sealAmeFrame(sender, acrTcp, newSeq[byte](40))
      opened: Answer[AmePacket] = default(Answer[AmePacket])
    ## One byte and forty bytes leave the same size frame.
    check short.len == longer.len
    check ameFrameOverheadBytes(sender) ==
      ameFrameHeaderLen + fomkeWireLen(0, aatl32) + 64
    opened = openAmeFrame(receiver, acrTcp, short)
    check opened.ok
    check opened.value.payload == @[byte 1]
    opened = openAmeFrame(receiver, acrTcp, longer)
    check opened.ok
    check opened.value.payload == newSeq[byte](40)

  # {.testKind: tkUnit.}
  test "the header says a frame is padded and the tag covers that":
    var
      sender: AmeSession = initAmeSession(paddedAuth(aerInitiator),
        peerTrustRequired = false)
      plain: AmeSession = initAmeSession(exactAuth(aerInitiator),
        peerTrustRequired = false)
      padded: ByteSeq = sealAmeFrame(sender, acrTcp, @[byte 1, 2, 3])
      bare: ByteSeq = sealAmeFrame(plain, acrTcp, @[byte 1, 2, 3])
      receiver: AmeSession = initAmeSession(exactAuth(aerResponder),
        peerTrustRequired = false)
      opened: Answer[AmePacket] = default(Answer[AmePacket])
    check (decodeAmeFrameHeader(padded).flags and ameFrameFlagPadded) != 0'u8
    check decodeAmeFrameHeader(bare).flags == 0'u8
    ## An endpoint that did not agree to padding refuses the frame instead of
    ## handing 61 bytes of filler up as data.
    opened = openAmeFrame(receiver, acrTcp, padded)
    check not opened.ok

  # {.testKind: tkEdgeCase.}
  test "an unknown frame flag is refused, not ignored":
    var
      plain: AmeSession = initAmeSession(exactAuth(aerInitiator),
        peerTrustRequired = false)
      frame: ByteSeq = sealAmeFrame(plain, acrTcp, @[byte 1, 2, 3])
    ## Bit 4 means nothing today. A build that meets it must stop, because a
    ## flag it cannot honour may change what the payload means.
    frame[5] = frame[5] or 0x10'u8
    expect ValueError:
      discard decodeAmeFrameHeader(frame)

  # {.testKind: tkUnit.}
  test "the padding policy travels with the exchange request":
    var
      layout: AmeSuiteLayout = exactLayout()
      tier: AmeMaskTier = exactTier(layout, 2'u32, 0b11000000'u8)
      request: AmeExchangeRequest = initAmeExchangeRequest(exactKems, tier,
        0b01000000'u8, AmeRuntimeParams(authTagLen: aatl16,
        padding: apadBlock64))
      encoded: ByteSeq = encodeAmeExchangeRequest(request)
      decoded: AmeExchangeRequest = default(AmeExchangeRequest)
    check encoded.len == ameExchangeRequestFixedLen + 1
    decoded = decodeAmeExchangeRequest(exactKems, 0b10000000'u8, encoded)
    check decoded.params.padding == apadBlock64
    check decoded.params.authTagLen == aatl16
    ## A byte that names no policy is refused rather than read as "off".
    encoded[^1] = 7'u8
    expect ValueError:
      discard decodeAmeExchangeRequest(exactKems, 0b10000000'u8, encoded)

  # {.testKind: tkIntegration.}
  test "padding can be switched on at a rotation and both sides follow":
    var
      client: AmeSession = exactUpgradeSession(aerInitiator)
      server: AmeSession = exactUpgradeSession(aerResponder)
      target: AmeMaskTier = exactTier(client.auth.current.layout, 2'u32,
        0b11000000'u8)
      request: AmeExchangeRequest = default(AmeExchangeRequest)
      offerFrame: ByteSeq = @[]
      replyFrame: ByteSeq = @[]
      readyFrame: ByteSeq = @[]
      frame: ByteSeq = @[]
      opened: Answer[AmePacket] = default(Answer[AmePacket])
    installSignaturePeers(client, server)
    ## Nothing changes on the wire yet: the live epoch's tags are bound to
    ## the values it was created with.
    setAmePadding(client, apadBlock64)
    check nextAmeParams(client).padding == apadBlock64
    check ameParams(client).padding == apadNone
    frame = sealAmeFrame(client, acrTcp, @[byte 1])
    check decodeAmeFrameHeader(frame).flags == 0'u8
    check openAmeFrame(server, acrTcp, frame).ok
    ## The staged value rides in the exchange request, so the responder
    ## adopts it and the two rotate onto it together.
    request = initAmeExchangeRequest(exactKems, target, 0b01000000'u8,
      nextAmeParams(client))
    offerFrame = beginAmeExchangeFrame(client, acrTcp, request)
    replyFrame = answerAmeExchangeFrame(server, acrTcp, offerFrame)
    ## Epoch-ready is the first frame of the NEW epoch, so it is already
    ## padded, and the responder has to strip it with the policy it has only
    ## staged -- not the one still in force on its side.
    readyFrame = finishAmeExchangeFrame(client, acrTcp, replyFrame)
    check (decodeAmeFrameHeader(readyFrame).flags and
      ameFrameFlagPadded) != 0'u8
    confirmAmeExchangeFrame(server, acrTcp, readyFrame)
    check ameParams(client).padding == apadBlock64
    check ameParams(server).padding == apadBlock64
    frame = sealAmeFrame(client, acrTcp, @[byte 2, 3])
    check (decodeAmeFrameHeader(frame).flags and ameFrameFlagPadded) != 0'u8
    opened = openAmeFrame(server, acrTcp, frame)
    check opened.ok
    check opened.value.payload == @[byte 2, 3]

suite "the path profile reaches the session":
  ## `AmeSession.pathLane` used to be written and never read, which made it
  ## look as though DAC's parameter feedback reached a live session when it
  ## did not.
  # {.testKind: tkRegression.}
  test "a session hands back the parameter set its path profile calls for":
    var
      clean: AmeSession = initAmeSession(exactAuth(aerInitiator),
        pathLane = dplCleanPath)
      lossy: AmeSession = initAmeSession(exactAuth(aerInitiator),
        pathLane = dplLossyPath)
      thin: AmeSession = initAmeSession(exactAuth(aerInitiator),
        pathLane = dplThinPath)
    check clean.ameSessionPathDefaults().pathLane == dplCleanPath
    check lossy.ameSessionPathDefaults().pathLane == dplLossyPath
    ## A lossy path asks for more repair than a clean one, and a thin path
    ## asks for smaller chunks. That is the whole point of the feedback.
    check lossy.ameSessionPathDefaults().parityShards >
      clean.ameSessionPathDefaults().parityShards
    check thin.ameSessionPathDefaults().chunkBytes <
      clean.ameSessionPathDefaults().chunkBytes

  # {.testKind: tkRegression.}
  test "the path profile never moves a protection parameter":
    var
      clean: AmeSession = initAmeSession(exactAuth(aerInitiator),
        pathLane = dplCleanPath)
      lossy: AmeSession = initAmeSession(exactAuth(aerInitiator),
        pathLane = dplLossyPath)
    ## Loss is attacker-induced. If the tier, the tag length or the padding
    ## followed it, an attacker who can drop packets could weaken the
    ## protection by dropping them.
    check clean.auth.current.tier == lossy.auth.current.tier
    check clean.auth.current.params.authTagLen ==
      lossy.auth.current.params.authTagLen
    check clean.auth.current.params.padding ==
      lossy.auth.current.params.padding

suite "the session-level skip and cache controls":
  ## `discardAmeSessionSkipped` is the documented way out of a session that
  ## can neither receive across a gap nor rekey. It was reachable only
  ## through its FOMKE-level half until now, so the session wrapper -- which
  ## also has to rebuild the send cache -- went unexercised.

  # {.testKind: tkRegression, covers: "ameSessionStackDepth", pins: "a full rotation has to deepen BOTH endpoints by the same amount or nothing opens".}
  test "a full rotation deepens what was on, and adds a slot at depth one":
    ## The end-to-end version of the stacking story. Two sessions rotate onto a
    ## tier using both KEM slots, with the default rekey mask -- so every slot
    ## runs a new exchange -- and both sides must come out with the same stacks.
    ## If they did not, the first frame after the rotation would fail to open.
    var
      A: AmeSession = exactUpgradeSession(aerInitiator)
      B: AmeSession = exactUpgradeSession(aerResponder)
      target: AmeMaskTier = exactTier(A.auth.current.layout, 2'u32,
        0b11000000'u8)
      step: AmeTierStep = default(AmeTierStep)
      offer: AmeExchangeOffer = default(AmeExchangeOffer)
      reply: AmeExchangeReply = default(AmeExchangeReply)
      commit: FomkeUpgradeCommit = default(FomkeUpgradeCommit)
      before: uint32 = 0'u32
    installSignaturePeers(A, B)
    before = ameSessionStackDepth(A)
    check before == ameSessionStackDepth(B)
    ## No mask named, so every slot the tier uses is exchanged: the one it adds
    ## AND the one that was already established.
    step = requestAmeTier(A, 2'u32)
    check step.exchangeMask == 0b11000000'u8
    offer = beginAmeSessionExchange(A, step.request)
    reply = answerAmeSessionExchange(B, offer)
    stageAmeSessionFomkeUpgrade(B)
    finishAmeSessionExchange(A, reply)
    commit = A.fomke.pending.commit
    confirmFomkeUpgrade(A.fomke, commit)
    confirmAmeSessionExchange(B, offer.requestId,
      B.pendingIncoming.candidate.epochId, target, commit)
    ## Same epoch and the same stacks on both sides. If these differed by one
    ## bit the next frame would fail to open.
    check A.auth.current.epochId == B.auth.current.epochId
    check A.auth.current.exchange.stackedSecrets[0] ==
      B.auth.current.exchange.stackedSecrets[0]
    check A.auth.current.exchange.stackedSecrets[1] ==
      B.auth.current.exchange.stackedSecrets[1]
    ## The slot that was already established really did go one deeper -- that
    ## is the default rekey mask doing its job.
    check A.auth.current.exchange.generation[0] == before + 1'u32
    check B.auth.current.exchange.generation[0] == before + 1'u32
    ## And yet the SESSION is still one deep, because the slot this rotation
    ## added has run exactly once. That is what "shallowest" means and why it
    ## is the honest number: bringing in another algorithm does not deepen a
    ## session, it hands an attacker a shallower slot to aim at. Depth comes
    ## back up by rotating again on the tier now in force.
    check A.auth.current.exchange.generation[1] == 1'u32
    check ameSessionStackDepth(A) == 1'u32
    check ameSessionStackDepth(B) == 1'u32
  # {.testKind: tkRegression.}
  test "giving up on skipped messages clears them and says how many":
    var
      a: AmeSession = initAmeSession(exactAuth(aerInitiator),
        peerTrustRequired = false)
      b: AmeSession = initAmeSession(exactAuth(aerResponder),
        peerTrustRequired = false)
      lost: ByteSeq = @[]
      arrived: ByteSeq = @[]
      opened: Answer[AmePacket] = default(Answer[AmePacket])
    ## The datagram carrier is where this arises: the TCP carrier requires
    ## an exact sequence, so a gap there is refused outright, while DAC uses
    ## a replay window and lets a later frame through.
    lost = sealAmeFrame(a, acrDac, @[byte 1])
    arrived = sealAmeFrame(a, acrDac, @[byte 2])
    discard lost
    opened = openAmeFrame(b, acrDac, arrived)
    check opened.ok
    check ameSessionSkippedMessages(b) == 1
    check discardAmeSessionSkipped(b) == 1
    check ameSessionSkippedMessages(b) == 0
    ## The message given up on stays shut even if it does turn up.
    opened = openAmeFrame(b, acrDac, lost)
    check not opened.ok

  # {.testKind: tkUnit.}
  test "the send cache asks to be refilled only once it is configured":
    var
      a: AmeSession = initAmeSession(exactAuth(aerInitiator),
        peerTrustRequired = false)
    ## Off by default, so nothing to refill and nothing held in memory.
    check not ameFomkeSendCacheNeedsRefill(a)
    setAmeFomkePregeneration(a, enabled = true, messageCount = 4)
    check not ameFomkeSendCacheNeedsRefill(a)
    ## Half of it spent is the point at which a refill is worth doing.
    check fomkePreparedMessages(a.fomkeSendCache) == 4

suite "the inbox modes":
  ##   capacity   reserved now   opened packet queued for recv
  ##   --------   ------------   -----------------------------
  ##   64         64 slots       yes
  ##   0          nothing        yes, the inbox grows on demand
  ##   -1         nothing        no -- only in the open result

  # {.testKind: tkUnit, covers: "setAmeInbox".}
  test "each capacity reserves and queues as its table row says":
    var
      sender: AmeSession = initAmeSession(exactAuth(aerInitiator),
        peerTrustRequired = false)
      fixed: AmeSession = initAmeSession(exactAuth(aerResponder),
        inboxCapacity = 64, peerTrustRequired = false)
      growing: AmeSession = initAmeSession(exactAuth(aerResponder),
        inboxCapacity = ameInboxGrowing, peerTrustRequired = false)
      none: AmeSession = initAmeSession(exactAuth(aerResponder),
        inboxCapacity = ameNoInbox, peerTrustRequired = false)
      frame: ByteSeq = @[]
      opened: Answer[AmePacket] = default(Answer[AmePacket])
      p: AmePacket = default(AmePacket)
    check inboxCapacity(fixed) == 64
    check inboxCapacity(growing) == 0
    check inboxCapacity(none) == 0
    frame = sealAmeFrame(sender, acrDac, @[byte 7])
    check openAmeFrame(fixed, acrDac, frame).ok
    check openAmeFrame(growing, acrDac, frame).ok
    opened = openAmeFrame(none, acrDac, frame)
    check opened.ok
    check opened.value.payload == @[byte 7]
    check pending(fixed) == 1
    check pending(growing) == 1
    check inboxCapacity(growing) >= 1
    check pending(none) == 0
    check not recv(none, p)
    check recv(growing, p)
    check p.payload == @[byte 7]

  # {.testKind: tkEdgeCase, covers: "setAmeInbox".}
  test "switching a live session to no inbox drops what was queued":
    var
      sender: AmeSession = initAmeSession(exactAuth(aerInitiator),
        peerTrustRequired = false)
      receiver: AmeSession = initAmeSession(exactAuth(aerResponder),
        peerTrustRequired = false)
    check openAmeFrame(receiver, acrDac, sealAmeFrame(sender, acrDac, @[byte 1])).ok
    check pending(receiver) == 1
    setAmeInbox(receiver, ameNoInbox)
    check pending(receiver) == 0
    check not receiver.keepsInbox
    check openAmeFrame(receiver, acrDac, sealAmeFrame(sender, acrDac, @[byte 2])).ok
    check pending(receiver) == 0
    expect ValueError:
      setAmeInbox(receiver, -2)
