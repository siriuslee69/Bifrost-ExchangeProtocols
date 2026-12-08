## ---------------------------------------------------------------------
## AME DAC Relay <- the loop, the peer table and the crypto, assembled
## ---------------------------------------------------------------------

import std/unittest

import ../../src/protocols/types
import ../../src/protocols/ame/types
import ../../src/protocols/ame/level1/exchange_paths
import ../../src/protocols/ame/level1/derivation
import ../../src/protocols/ame/level1/secret_stack
import ../../src/protocols/ame/level1/suites
import ../../src/protocols/ame/level2/framing
import ../../src/protocols/ame/level3/dac_relay
import ../../src/protocols/ame/level3/secure_package
import ../../src/protocols/dac/types
import ../../src/protocols/dac/level0/defaults
import ../../src/protocols/dac/level0/path_stats
import ../../src/protocols/dac/level2/package_transfer
import ../../src/protocols/ame/level1/compression
import ../../src/protocols/dac/level3/link
import ../../src/protocols/dac/level3/link_table
import runePragmas

const
  exactKems: AmeKemAlgorithms = [akaFireSaber, akaX25519, akaFireSaber]

proc exactAuth(role: AmeEndpointRole = aerInitiator): AmeAuthPackage =
  ## One established epoch both endpoints share.
  var
    layout: AmeSuiteLayout = defaultAmeLayout(exactKems)
    tier: AmeMaskTier = initAmeMaskTier(layout, 1'u32,
      initAmeTierMasks(0b10000000'u8,
        occupiedAmeMask(layout.ciphers.length),
        occupiedAmeMask(layout.macs.length),
        occupiedAmeMask(layout.hashes.length),
        occupiedAmeMask(layout.signatures.length),
        occupiedAmeMask(layout.kdfs.length)))
    state: AmeExchangeState = initAmeExchangeState(exactKems)
  applyAmeExchange(state, defaultAmeLayout(exactKems), initAmeExchangeRequest(exactKems, tier,
    0b10000000'u8), [@[byte 9, 8, 7, 6, 5, 4, 3, 2]])
  result = initAmeAuthPackage(layout, tier, state, endpointRole = role)

proc peerSessions(): tuple[a: AmeSession, b: AmeSession] =
  ## Two sessions on one epoch, facing each other.
  ## Roles are fixed before construction: a session starts its ratchet at
  ## once, and the role decides which lane it sends on.
  result.a = initAmeSession(exactAuth(aerInitiator), peerTrustRequired = false)
  result.b = initAmeSession(exactAuth(aerResponder), peerTrustRequired = false)

proc rampBytes(n: int): ByteSeq =
  ## n: payload length filled with a deterministic ramp.
  var
    i: int = 0
  result = newSeq[uint8](n)
  while i < n:
    result[i] = uint8((i * 13 + 7) mod 251)
    i = i + 1

proc keyA(): DacLinkKey =
  result = initDacLinkKey("10.0.0.1", 7000'u16, dlcDatagram)

proc keyB(): DacLinkKey =
  result = initDacLinkKey("10.0.0.2", 7001'u16, dlcDatagram)

proc feedLossReport(R: var AmeDacRelay, slot: int) =
  ## R/slot: relay and the peer whose link is handed a heavy-loss report,
  ## fed straight into the loop so the test does not depend on a live peer
  ## having measured it.
  var
    stats: DacPathStats = default(DacPathStats)
  stats.lossPpm = 90_000'u32
  stats.rttMs = 400'u16
  stats.jitterMs = 200'u16
  stats.mtuHint = 1200'u16
  discard feedDacMessage(R.table.slots[slot].link, dmkPathStats,
    encodeDacPathStats(stats), 0'u32)

suite "AME DAC relay admission":
  # {.testKind: tkIntegration.}
  test "a peer with a session gets a slot; one without gets nothing":
    var
      P = peerSessions()
      R: AmeDacRelay = initAmeDacRelay(dacDefaultsFor(dscBadSignal), 5'u64,
        capacity = 4)
      admitted = admitAmeDacPeer(R, keyA(), P.a, 0'u32)
      step: AmeDacRelayStep = default(AmeDacRelayStep)
    check admitted.ok
    check admitted.value >= 0
    check ameDacRelayLive(R) == 1
    step = feedAmeDacDatagram(R, keyB(), rampBytes(80), 0'u32)
    check step.kind == adrDropped
    check step.err == "DAC datagram from a peer with no session"
    check R.dropped == 1'u32

  # {.testKind: tkIntegration.}
  test "releasing a peer erases its session with its slot":
    var
      P = peerSessions()
      R: AmeDacRelay = initAmeDacRelay(dacDefaultsFor(dscBadSignal), 5'u64,
        capacity = 4)
      slot: int = 0
    discard admitAmeDacPeer(R, keyA(), P.a, 0'u32)
    slot = ameDacPeerSlot(R, keyA())
    check slot >= 0
    check R.sessions[slot].sessionId == P.a.sessionId
    check releaseAmeDacPeer(R, keyA())
    check ameDacRelayLive(R) == 0
    check R.sessions[slot].sessionId == 0'u64
    check not releaseAmeDacPeer(R, keyA())

  # {.testKind: tkEdgeCase.}
  test "a full relay refuses a new peer rather than evicting a live one":
    var
      R: AmeDacRelay = initAmeDacRelay(dacDefaultsFor(dscBadSignal), 5'u64,
        capacity = 2)
      P = peerSessions()
      first = admitAmeDacPeer(R, keyA(), P.a, 0'u32)
      second = admitAmeDacPeer(R, keyB(), P.b, 0'u32)
      third = admitAmeDacPeer(R,
        initDacLinkKey("10.0.0.3", 7003'u16, dlcDatagram), P.a, 0'u32)
    check first.ok
    check second.ok
    check not third.ok
    check third.value == -1
    check ameDacRelayLive(R) == 2

suite "AME DAC relay transfer":
  # {.testKind: tkIntegration.}
  test "a whole package crosses the relay, sealed the entire way":
    var
      P = peerSessions()
      sender: AmeDacRelay = initAmeDacRelay(dacDefaultsFor(dscBadSignal), 1'u64)
      receiver: AmeDacRelay = initAmeDacRelay(dacDefaultsFor(dscBadSignal), 2'u64)
      payload: ByteSeq = rampBytes(12_000)
      out1: AmeDacRelayStep = default(AmeDacRelayStep)
      step: AmeDacRelayStep = default(AmeDacRelayStep)
      done: bool = false
      i: int = 0
    discard admitAmeDacPeer(sender, keyB(), P.a, 0'u32)
    discard admitAmeDacPeer(receiver, keyA(), P.b, 0'u32)
    out1 = sendAmeDacPackage(sender, keyB(), 42'u64, payload, 0'u32)
    check out1.kind == adrProgress
    check out1.send.len > 0
    while i < out1.send.len:
      step = feedAmeDacDatagram(receiver, keyA(), out1.send[i], uint32(i))
      if step.kind == adrPackageComplete:
        check step.payload == payload
        done = true
      i = i + 1
    check done

  # {.testKind: tkIntegration.}
  test "every datagram on the wire is an authenticated AME frame":
    var
      P = peerSessions()
      sender: AmeDacRelay = initAmeDacRelay(dacDefaultsFor(dscBadSignal), 1'u64)
      receiver: AmeDacRelay = initAmeDacRelay(dacDefaultsFor(dscBadSignal), 2'u64)
      out1: AmeDacRelayStep = default(AmeDacRelayStep)
      tampered: ByteSeq = default(ByteSeq)
      step: AmeDacRelayStep = default(AmeDacRelayStep)
      i: int = 0
      refused: int = 0
    discard admitAmeDacPeer(sender, keyB(), P.a, 0'u32)
    discard admitAmeDacPeer(receiver, keyA(), P.b, 0'u32)
    out1 = sendAmeDacPackage(sender, keyB(), 7'u64, rampBytes(3_000), 0'u32)
    while i < out1.send.len:
      tampered = out1.send[i]
      tampered[tampered.len div 2] = tampered[tampered.len div 2] xor 0x01'u8
      step = feedAmeDacDatagram(receiver, keyA(), tampered, uint32(i))
      if step.kind == adrDropped:
        refused = refused + 1
      i = i + 1
    check refused == out1.send.len
    check receiver.dropped == uint32(out1.send.len)

  # {.testKind: tkEdgeCase.}
  test "rubbish from an admitted peer is dropped, never raised":
    var
      P = peerSessions()
      R: AmeDacRelay = initAmeDacRelay(dacDefaultsFor(dscBadSignal), 3'u64)
      step: AmeDacRelayStep = default(AmeDacRelayStep)
      i: int = 0
      broke: bool = false
    discard admitAmeDacPeer(R, keyA(), P.b, 0'u32)
    while i < 400 and not broke:
      try:
        step = feedAmeDacDatagram(R, keyA(), rampBytes(i mod 200), uint32(i))
        if step.kind != adrDropped:
          checkpoint("rubbish was not dropped at round " & $i)
          broke = true
      except CatchableError as e:
        checkpoint("relay escaped an error at round " & $i & ": " & e.msg)
        broke = true
      except Defect as e:
        checkpoint("relay raised a Defect at round " & $i & ": " & e.msg)
        broke = true
      i = i + 1
    check not broke
    check ameDacRelayLive(R) == 1

  # {.testKind: tkIntegration.}
  test "a package survives loss, repairing over the sealed lane":
    var
      P = peerSessions()
      sender: AmeDacRelay = initAmeDacRelay(dacDefaultsFor(dscBadSignal), 1'u64)
      receiver: AmeDacRelay = initAmeDacRelay(dacDefaultsFor(dscBadSignal), 2'u64)
      payload: ByteSeq = rampBytes(14_000)
      toReceiver: seq[ByteSeq] = @[]
      toSender: seq[ByteSeq] = @[]
      steps: seq[AmeDacRelayStep] = @[]
      step: AmeDacRelayStep = default(AmeDacRelayStep)
      nowMs: uint32 = 0'u32
      done: bool = false
      tick: int = 0
      i: int = 0
    discard admitAmeDacPeer(sender, keyB(), P.a, 0'u32)
    discard admitAmeDacPeer(receiver, keyA(), P.b, 0'u32)
    toReceiver = sendAmeDacPackage(sender, keyB(), 9'u64, payload, 0'u32).send
    i = 0
    while i < toReceiver.len:
      if i mod 4 == 3:
        toReceiver[i] = @[]
      i = i + 1
    while tick < 40 and not done:
      nowMs = nowMs + 60'u32
      i = 0
      while i < toReceiver.len:
        if toReceiver[i].len > 0:
          step = feedAmeDacDatagram(receiver, keyA(), toReceiver[i], nowMs)
          toSender.add(step.send)
          if step.kind == adrPackageComplete:
            check step.payload == payload
            done = true
        i = i + 1
      toReceiver = @[]
      i = 0
      while i < toSender.len:
        step = feedAmeDacDatagram(sender, keyB(), toSender[i], nowMs)
        toReceiver.add(step.send)
        i = i + 1
      toSender = @[]
      steps = tickAmeDacRelay(receiver, nowMs)
      i = 0
      while i < steps.len:
        toSender.add(steps[i].send)
        i = i + 1
      steps = tickAmeDacRelay(sender, nowMs)
      i = 0
      while i < steps.len:
        toReceiver.add(steps[i].send)
        i = i + 1
      tick = tick + 1
    check done

suite "AME DAC relay bounds":
  # {.testKind: tkIntegration.}
  test "a swept peer releases its session as well as its slot":
    var
      P = peerSessions()
      R: AmeDacRelay = initAmeDacRelay(dacDefaultsFor(dscBadSignal), 5'u64,
        capacity = 4, idleMs = 50'u32)
      slot: int = 0
    discard admitAmeDacPeer(R, keyA(), P.a, 0'u32)
    slot = ameDacPeerSlot(R, keyA())
    check sweepAmeDacRelay(R, 10'u32) == 0
    check sweepAmeDacRelay(R, 100'u32) == 1
    check ameDacRelayLive(R) == 0
    check R.sessions[slot].sessionId == 0'u64

  # {.testKind: tkEdgeCase.}
  test "sending to a peer with no session is refused, not attempted":
    var
      R: AmeDacRelay = initAmeDacRelay(dacDefaultsFor(dscBadSignal), 5'u64)
      step: AmeDacRelayStep = sendAmeDacPackage(R, keyA(), 1'u64,
        rampBytes(100), 0'u32)
    check step.kind == adrDropped
    check step.err == "DAC relay has no session for that peer"

suite "every word DAC has is a word the loop acts on":
  ## This used to be a test that TWO lists agreed. `dacFrameOpensLink` decided
  ## whether a bare, unauthenticated DAC1 frame from a stranger could claim a
  ## slot, and `dacLinkHandlesKind` decided whether the loop had a branch for
  ## that kind. They had already drifted once -- `dmkPathProbe` was on the
  ## first list and not the second, so 40 probes from 40 addresses filled a
  ## 4-slot table with entries the loop then ignored.
  ##
  ## Both halves of that trap are gone now. The bare framing went first, so a
  ## kind is only ever seen after `openAmeDacControl` has checked the tag.
  ## Then the four kinds the loop had no branch for went too, so the enum and
  ## the handled set are the same list and cannot disagree.

  # {.testKind: tkRegression, covers: "dacLinkHandlesKind", pins: "a message kind the loop silently ignores".}
  test "the enum IS the list of kinds the loop acts on":
    var
      handled: int = 0
      total: int = 0
      k: DacMessageKind = default(DacMessageKind)
    for k in DacMessageKind:
      total = total + 1
      if dacLinkHandlesKind(k):
        handled = handled + 1
    ## Thirteen words, twelve of them real. Only `dmkUnknown` -- the byte no kind
    ## claims -- is unhandled, and that is the whole difference. The two brake
    ## words have a branch each: `dmkBrake` acts, `dmkBrakeStance` is answered
    ## with a reason, because an endpoint is not the one who reads it. The two
    ## admin words belong to the application and are answered with a reason.
    check total == 13
    check handled == 12
    check not dacLinkHandlesKind(dmkUnknown)

suite "secure package over the relay":
  # {.testKind: tkIntegration.}
  test "a secure package crosses the relay and restores its plaintext":
    var
      P = peerSessions()
      sender: AmeDacRelay = initAmeDacRelay(dacDefaultsFor(dscCleanLan), 1'u64)
      receiver: AmeDacRelay = initAmeDacRelay(dacDefaultsFor(dscCleanLan), 2'u64)
      plaintext: ByteSeq = rampBytes(9_000)
      out1: AmeDacRelayStep = default(AmeDacRelayStep)
      step: AmeDacRelayStep = default(AmeDacRelayStep)
      restored: AmeSecurePackageResult = default(AmeSecurePackageResult)
      done: bool = false
      i: int = 0
    discard admitAmeDacPeer(sender, keyB(), P.a, 0'u32)
    discard admitAmeDacPeer(receiver, keyA(), P.b, 0'u32)
    out1 = sendAmeSecurePackage(sender, keyB(), 3'u64, plaintext, 0'u32)
    check out1.kind == adrProgress
    while i < out1.send.len:
      step = feedAmeDacDatagram(receiver, keyA(), out1.send[i], uint32(i))
      if step.kind == adrPackageComplete:
        restored = openAmeSecurePackageStep(3'u64, step)
        check restored.ok
        check restored.payload == plaintext
        done = true
      i = i + 1
    check done

  # {.testKind: tkIntegration.}
  test "the relay path carries no package seal, because it needs none":
    var
      P = peerSessions()
      sender: AmeDacRelay = initAmeDacRelay(dacDefaultsFor(dscCleanLan), 1'u64)
      plaintext: ByteSeq = rampBytes(4_000)
      relayed: AmeDacRelayStep = default(AmeDacRelayStep)
      stored: AmeSecurePackagePlan = default(AmeSecurePackagePlan)
      relayedBytes: int = 0
      i: int = 0
    discard admitAmeDacPeer(sender, keyB(), P.a, 0'u32)
    relayed = sendAmeSecurePackage(sender, keyB(), 5'u64, plaintext, 0'u32)
    stored = planAmeSecurePackage(P.a.auth, 5'u64, plaintext,
      dacDefaultsFor(dscCleanLan))
    while i < relayed.send.len:
      relayedBytes = relayedBytes + relayed.send[i].len
      i = i + 1
    check relayedBytes > 0
    ## The store-and-forward plan carries an ASP1 envelope; the relay does not,
    ## because every datagram is sealed and the manifest digest is authentic.
    check stored.package.manifest.totalLen >
      uint64(len(encodeAmeCompressed(plaintext,
        defaultAmeCompressionPolicy())))

  # {.testKind: tkIntegration.}
  test "a package that leaves through a file still carries its own seal":
    var
      P = peerSessions()
      plaintext: ByteSeq = rampBytes(4_000)
      stored: AmeSecurePackagePlan = planAmeSecurePackage(P.a.auth, 5'u64,
        plaintext, dacDefaultsFor(dscCleanLan))
      incoming: DacPackageReceiver = initDacPackageReceiver(
        stored.package.manifest)
      restored: AmeSecurePackageResult = default(AmeSecurePackageResult)
      wrong: AmeSecurePackageResult = default(AmeSecurePackageResult)
      i: int = 0
    while i < stored.package.chunks.len:
      acceptDacPackageChunk(incoming, stored.package.chunks[i])
      i = i + 1
    restored = finishAmeSecurePackage(P.b.auth, incoming, stored.compression)
    check restored.ok
    check restored.payload == plaintext
    ## Bound to its package id: the same bytes under another id do not open.
    wrong = restoreAmeSecurePackage(P.b.auth, 6'u64,
      finishDacPackage(incoming).payload, stored.compression)
    check not wrong.ok
    check wrong.err == "AME secure-package authentication failed"

  # {.testKind: tkEdgeCase.}
  test "an incomplete relay step cannot be opened as a package":
    var
      P = peerSessions()
      step: AmeDacRelayStep = default(AmeDacRelayStep)
      got: AmeSecurePackageResult = default(AmeSecurePackageResult)
    step.kind = adrProgress
    got = openAmeSecurePackageStep(1'u64, step)
    check not got.ok
    check got.err == "AME secure package needs a completed relay step"

suite "DAC path reports move a lane without being asked to":
  # {.testKind: tkIntegration.}
  test "a completed package reports what this side measured":
    var
      P = peerSessions()
      sender: AmeDacRelay = initAmeDacRelay(dacDefaultsFor(dscCleanLan), 1'u64)
      receiver: AmeDacRelay = initAmeDacRelay(dacDefaultsFor(dscCleanLan), 2'u64)
      payload: ByteSeq = rampBytes(9_000)
      out1: AmeDacRelayStep = default(AmeDacRelayStep)
      step: AmeDacRelayStep = default(AmeDacRelayStep)
      replied: int = 0
      i: int = 0
    discard admitAmeDacPeer(sender, keyB(), P.a, 0'u32)
    discard admitAmeDacPeer(receiver, keyA(), P.b, 0'u32)
    out1 = sendAmeDacPackage(sender, keyB(), 31'u64, payload, 0'u32)
    while i < out1.send.len:
      step = feedAmeDacDatagram(receiver, keyA(), out1.send[i], uint32(i))
      if step.kind == adrPackageComplete:
        ## The commit AND the path report both come back, sealed like
        ## everything else on the lane.
        replied = step.send.len
      i = i + 1
    check replied == 2

  # {.testKind: tkIntegration.}
  test "a peer's report moves this side's lane, one step at a time":
    var
      P = peerSessions()
      R: AmeDacRelay = initAmeDacRelay(dacDefaultsFor(dscSameRoom), 7'u64)
      slot: int = 0
      before: DacPathLane = default(DacPathLane)
    discard admitAmeDacPeer(R, keyA(), P.a, 0'u32)
    slot = ameDacPeerSlot(R, keyA())
    before = R.table.slots[slot].link.defaults.pathLane
    check before == dplSuperCleanPath
    ## A report of heavy loss should walk the lane down, not teleport it.
    feedLossReport(R, slot)
    check R.table.slots[slot].link.pathMoves == 1'u16
    check R.table.slots[slot].link.defaults.pathLane != before
    check R.table.slots[slot].link.defaults.pathLane == dplCleanPath

  # {.testKind: tkEdgeCase.}
  test "a report cannot move a lane out from under a package in flight":
    var
      P = peerSessions()
      R: AmeDacRelay = initAmeDacRelay(dacDefaultsFor(dscSameRoom), 7'u64)
      slot: int = 0
    discard admitAmeDacPeer(R, keyA(), P.a, 0'u32)
    slot = ameDacPeerSlot(R, keyA())
    discard sendAmeDacPackage(R, keyA(), 4'u64, rampBytes(6_000), 0'u32)
    feedLossReport(R, slot)
    check R.table.slots[slot].link.pathMoves == 0'u16
    check R.table.slots[slot].link.defaults.pathLane == dplSuperCleanPath

suite "when the relay cannot seal what it wants to say":
  ## Sealing a reply and receiving a package are two different facts, and only
  ## one of them can fail on the way out. A relay that muddles them either
  ## destroys bytes it already holds, or leaves a link unable to send ever
  ## again. Both had happened. The lever both tests use is the AME send
  ## sequence: exhaust it and every seal on that session refuses.

  # {.testKind: tkRegression, covers: "applyLinkStep", pins: "a verified payload discarded because its receipt could not be sealed".}
  test "a finished package still reaches the caller when the commit will not seal":
    ## HOLDS: a complete package, assembled, digest-checked, sitting in the
    ##        receiver's hands.
    ## TRIES: sealing the commit that says so, with the sequence exhausted.
    ## GETS:  the payload AND an error. It used to get neither -- the step
    ##        came back as a drop with the bytes thrown away, and since the
    ##        receive had already closed they were unrecoverable.
    var
      P = peerSessions()
      sender: AmeDacRelay = initAmeDacRelay(dacDefaultsFor(dscCleanLan), 1'u64)
      receiver: AmeDacRelay = initAmeDacRelay(dacDefaultsFor(dscCleanLan), 2'u64)
      payload: ByteSeq = rampBytes(3_000)
      out1: AmeDacRelayStep = default(AmeDacRelayStep)
      got: AmeDacRelayStep = default(AmeDacRelayStep)
      recovered: ByteSeq = @[]
      complained: bool = false
    discard admitAmeDacPeer(sender, keyB(), P.a, 0'u32)
    discard admitAmeDacPeer(receiver, keyA(), P.b, 0'u32)
    out1 = sendAmeDacPackage(sender, keyB(), 1'u64, payload, 0'u32)
    check out1.kind == adrProgress
    receiver.sessions[0].nextAmeSequence = high(uint32)
    for datagram in out1.send:
      got = feedAmeDacDatagram(receiver, keyA(), datagram, 1'u32)
      if got.kind == adrPackageComplete:
        recovered = got.payload
        complained = got.err.len > 0
    check recovered == payload
    check complained

  # {.testKind: tkRegression, covers: "sendAmeDacPackage", pins: "a failed send wedging the link forever".}
  test "a send that cannot be sealed leaves the link able to try again":
    ## HOLDS: a link with no package in flight.
    ## TRIES: sending one whose datagrams cannot be sealed.
    ## GETS:  a clean refusal, no half-package handed out, and a link that
    ##        works the moment the session does. It used to answer "DAC link
    ##        already has a package in flight" to every send from then on,
    ##        with no public way to clear it.
    var
      P = peerSessions()
      R: AmeDacRelay = initAmeDacRelay(dacDefaultsFor(dscCleanLan), 3'u64)
      payload: ByteSeq = rampBytes(3_000)
      bad: AmeDacRelayStep = default(AmeDacRelayStep)
      again: AmeDacRelayStep = default(AmeDacRelayStep)
      slot: int = 0
    discard admitAmeDacPeer(R, keyB(), P.a, 0'u32)
    slot = ameDacPeerSlot(R, keyB())
    R.sessions[slot].nextAmeSequence = high(uint32)
    bad = sendAmeDacPackage(R, keyB(), 1'u64, payload, 0'u32)
    check bad.kind == adrDropped
    check bad.err.len > 0
    ## Nothing half-sealed escapes: a send either happened or it did not.
    check bad.send.len == 0
    check not R.table.slots[slot].link.outgoing.active
    R.sessions[slot].nextAmeSequence = 1'u32
    again = sendAmeDacPackage(R, keyB(), 2'u64, payload, 0'u32)
    check again.kind == adrProgress
    check again.err.len == 0
    check again.send.len > 0

  # {.testKind: tkUnit, covers: "abandonDacPackage".}
  test "abandoning a package is idempotent and frees the slot":
    var
      d: DacScenarioDefaults = dacDefaultsFor(dscCleanLan)
      S: DacLink = initDacLink(d, 11'u64)
    discard beginDacPackage(S, 1'u64, rampBytes(3_000), 0'u32)
    check S.outgoing.active
    check abandonDacPackage(S)
    check not S.outgoing.active
    check not abandonDacPackage(S)
    ## And the link takes a new package, which is the whole point.
    check beginDacPackage(S, 2'u64, rampBytes(3_000), 0'u32).len > 0

suite "AME DAC relay reclaims what has gone":
  # {.testKind: tkRegression, covers: "tickAmeDacRelay", pins: "a link talking to a peer that had gone refreshed its own lastSeenMs".}
  test "a peer that never answers is reclaimed on the clock it was last heard on":
    ## What this pins.
    ##
    ## `lastSeenMs` means "when this peer was last heard from". Ticking is this
    ## side SPEAKING, and it used to refresh that timestamp -- so a link
    ## sending repair rounds at a peer that had closed its socket kept looking
    ## alive because WE were alive, and its slot was never reclaimed.
    ##
    ##   this side sends  ->  lastSeenMs = now  ->  the slot looks alive
    ##                                              on no evidence at all
    ##
    ## Here nobody ever answers, so the only honest reading of "last heard
    ## from" is the moment the peer was admitted.
    var
      P = peerSessions()
      relay: AmeDacRelay = initAmeDacRelay(dacDefaultsFor(dscCleanLan),
        9'u64, capacity = 4, idleMs = 5_000'u32)
      payload: ByteSeq = rampBytes(9_000)
      nowMs: uint32 = 0'u32
      i: int = 0
    check admitAmeDacPeer(relay, keyB(), P.a, nowMs).ok
    check ameDacRelayLive(relay) == 1
    discard sendAmeDacPackage(relay, keyB(), 41'u64, payload, nowMs)
    ## Four seconds of ticking, and every one of them is this side talking.
    ## The peer has said nothing, so nothing here may look like it did.
    while i < 40:
      nowMs = nowMs + 100'u32
      discard tickAmeDacRelay(relay, nowMs)
      i = i + 1
    check sweepAmeDacRelay(relay, nowMs) == 0
    check ameDacRelayLive(relay) == 1
    ## Past the idle window measured from ADMISSION, which is the last moment
    ## anything was actually heard.
    nowMs = nowMs + 2_000'u32
    discard tickAmeDacRelay(relay, nowMs)
    check sweepAmeDacRelay(relay, nowMs) == 1
    check ameDacRelayLive(relay) == 0

suite "AME DAC relay pacing":
  # {.testKind: tkUnit, covers: "ameDacSendDelayMs".}
  test "a peer's send delay stays inside its policy; a stranger's is zero":
    var
      P = peerSessions()
      R: AmeDacRelay = initAmeDacRelay(dacDefaultsFor(dscBadSignal), 5'u64,
        capacity = 4)
      slot: int = 0
      delay: uint16 = 0'u16
      i: int = 0
    check ameDacSendDelayMs(R, keyA()) == 0'u16
    discard admitAmeDacPeer(R, keyA(), P.a, 0'u32)
    slot = ameDacPeerSlot(R, keyA())
    while i < 50:
      delay = ameDacSendDelayMs(R, keyA())
      check delay <= R.table.slots[slot].link.policy.maxDelayMs
      check delay >= R.table.slots[slot].link.policy.minDelayMs or
        R.table.slots[slot].link.policy.maxDelayMs == 0'u16
      i = i + 1
    check ameDacSendDelayMs(R, keyB()) == 0'u16
