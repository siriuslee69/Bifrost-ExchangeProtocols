## -------------------------------------------------------------------------
## AME Handshake/Package Tests <- private identities, trust, and repair
## -------------------------------------------------------------------------
##
## The handshake under test hides who is talking. Only the two nonces and the
## key material travel in the clear; both certificates ride inside sealed
## blocks. These tests check that, and check what happens when each of the
## things that could go wrong does.

import std/[strutils, unittest]

import ../../src/protocols/types
import ../../src/protocols/config
import ../../src/protocols/ame/types
import ../../src/protocols/ame/level1/exchange_paths
import ../../src/protocols/ame/level1/suites
import ../../src/protocols/ame/level1/path_triggers
import ../../src/protocols/ame/level1/padding
import ../../src/protocols/ame/level1/signatures
import ../../src/protocols/ame/level2/wire
import ../../src/protocols/ame/level3/handshake
import ../../src/protocols/ame/level2/framing
import ../../src/protocols/fomke/types
import ../../src/protocols/fomke/level1/chain
import ../../src/protocols/ame/level1/compression
import ../../src/protocols/ame/level3/secure_package
import ../../src/protocols/ame/level3/handshake_wire
import ../../src/protocols/ame/level3/handshake_transport
import ../../src/protocols/ame/level3/handshake_package
import ../../src/protocols/dac/types
import ../../src/protocols/dac/level0/defaults
import ../../src/protocols/dac/level2/package_transfer
import runePragmas

const
  handshakeKems: AmeKemAlgorithms = [akaX25519, akaFireSaber]
  nowUnix: int64 = 500'i64
  validFrom: int64 = 100'i64
  validUntil: int64 = 1000'i64

proc handshakeLayout(): AmeSuiteLayout =
  result = defaultAmeLayout(handshakeKems)

proc handshakeTier(L: AmeSuiteLayout,
    kemMask: uint8 = 0b11000000'u8): AmeMaskTier {.role: configurator.} =
  result = initAmeMaskTier(L, 1'u32, initAmeTierMasks(kemMask,
    occupiedAmeMask(L.ciphers.length), occupiedAmeMask(L.macs.length),
    occupiedAmeMask(L.hashes.length), occupiedAmeMask(L.signatures.length),
    occupiedAmeMask(L.kdfs.length)))

proc handshakePath(L: AmeSuiteLayout, t: AmeMaskTier): AmeTierPath =
  result = initAmeTierPath(L, [t])

proc pskSecret(seed: byte): ByteSeq =
  ## seed: makes two provisioned secrets differ without being random.
  var i: int = 0
  result = newSeq[byte](32)
  while i < result.len:
    result[i] = byte(i + int(seed))
    i = i + 1

## One complete pair of endpoints, run to a finished session. Every test that
## needs a working handshake starts from here rather than repeating it.
type
  Pair = object
    authority: AmeAuthorityKey
    root: AmeAuthorityRoot
    clientKey: AmeIdentityKey
    serverKey: AmeIdentityKey
    clientCert: AmeIdentityCertificate
    serverCert: AmeIdentityCertificate
    auth: AmeAuthentication
    layout: AmeSuiteLayout
    tier: AmeMaskTier

proc newPair(name: string): Pair {.role: configurator.} =
  result.authority = initAmeAuthorityKey(name & "-root")
  result.root = initAmeAuthorityRoot(result.authority)
  result.clientKey = initAmeIdentityKey(name & "-client")
  result.serverKey = initAmeIdentityKey(name & "-server")
  result.clientCert = issueAmeIdentityCertificate(result.authority,
    result.clientKey, 11'u64, validFrom, validUntil)
  result.serverCert = issueAmeIdentityCertificate(result.authority,
    result.serverKey, 22'u64, validFrom, validUntil)
  result.auth = initAmeCertificateAuthentication(result.root)
  result.layout = handshakeLayout()
  result.tier = handshakeTier(result.layout)

suite "UDP address admission before handshake reassembly":
  # {.testKind: tkRegression, covers: "feedAmeHandshakeDatagram".}
  test "a bounded probe keeps no state and only its source can reserve a slot":
    const
      source = "dac://127.0.0.1:47656"
      other = "dac://127.0.0.1:47657"
      sid = 73'u64
    var
      S: AmeHandshakePackages = default(AmeHandshakePackages)
      secret: AmeCookieSecret = initAmeCookieSecret()
      probe: ByteSeq = encodeAmeHandshakeProbe(sid)
      step: AmeHandshakeFeed = S.feedAmeHandshakeDatagram(probe, source, secret, true)
      p: Pair = newPair("address")
      c: ByteSeq = @[]
      hello: AmeClientHandshake = default(AmeClientHandshake)
      record: ByteSeq = @[]
      frames: seq[ByteSeq] = @[]
    require step.ok and step.reply.len > 0
    check not step.done and step.reply.len <= probe.len
    check S.ameHandshakePackageCount() == 0
    c = readAmeHandshakeCookie(decodeAmeHandshakeFrame(step.reply), sid)
    hello = beginAmeHandshake(sid, p.layout, p.tier, cookie = c, a = p.auth)
    defer: clearAmeClientHandshake(hello)
    record = encodeAmeClientHelloFrame(hello.hello, retried = true)
    frames = ameHandshakeDatagrams(record)
    step = S.feedAmeHandshakeDatagram(frames[0], source, secret, true)
    check not step.done and S.ameHandshakePackageCount() == 0
    frames = ameHandshakeDatagrams(record, c)
    require frames.len > 1
    step = S.feedAmeHandshakeDatagram(frames[0], other, secret, true)
    check not step.done and S.ameHandshakePackageCount() == 0
    for frame in frames:
      step = S.feedAmeHandshakeDatagram(frame, source, secret, true)
      checkpoint(step.err)
      require step.ok
      if step.done:
        break
    check step.done and step.payload == record
    check S.ameHandshakePackageCount() == 0

suite "AME private handshake":
  # {.testKind: tkUnit.}
  test "seeded authority and peer identities are reproducible":
    var
      authoritySeeds: seq[ByteSeq] = @[]
      identitySeeds: seq[ByteSeq] = @[]
      algorithms: AmeSignatureAlgorithms = initAmeAlgorithms(
        defaultAmeSigSlots())
      authority0: AmeAuthorityKey = default(AmeAuthorityKey)
      authority1: AmeAuthorityKey = default(AmeAuthorityKey)
      identity0: AmeIdentityKey = default(AmeIdentityKey)
      identity1: AmeIdentityKey = default(AmeIdentityKey)
      seed: ByteSeq = @[]
      i: int = 0
      j: int = 0
    while i < int(algorithms.length):
      seed = newSeq[byte](32)
      j = 0
      while j < seed.len:
        seed[j] = uint8(j + 1 + i * 7)
        j = j + 1
      authoritySeeds.add(seed)
      seed = newSeq[byte](32)
      j = 0
      while j < seed.len:
        seed[j] = uint8(j + 33 + i * 7)
        j = j + 1
      identitySeeds.add(seed)
      i = i + 1
    authority0 = initAmeAuthorityKey("seeded-root", algorithms, authoritySeeds)
    authority1 = initAmeAuthorityKey("seeded-root", algorithms, authoritySeeds)
    identity0 = initAmeIdentityKey("seeded-peer", algorithms, identitySeeds)
    identity1 = initAmeIdentityKey("seeded-peer", algorithms, identitySeeds)
    check authority0.signingKeys == authority1.signingKeys
    check authority0.secretKeys == authority1.secretKeys
    check identity0.signingKeys == identity1.signingKeys
    check authority0.signingKeys.len == int(algorithms.length)

  # {.testKind: tkUnit.}
  test "neither certificate appears anywhere in the clear":
    var
      p: Pair = newPair("private")
      client: AmeClientHandshake = beginAmeHandshake(42'u64, p.layout, p.tier)
      server = answerAmeHandshake(client.hello, [handshakePath(p.layout,
        p.tier)], p.auth, p.serverCert, p.serverKey)
      helloWire: ByteSeq = @[]
      serverWire: ByteSeq = @[]
      finishWire: ByteSeq = @[]
      clientDone: AmeHandshakeResult = default(AmeHandshakeResult)
      subject: ByteSeq = @[]
      i: int = 0
      found: bool = false
    check server.ok
    helloWire = encodeAmeClientHello(client.hello)
    serverWire = encodeAmeServerHello(server.state.serverHello)
    clientDone = finishAmeHandshake(client, server.state.serverHello, p.auth,
      p.clientCert, p.clientKey, nowUnix)
    check clientDone.ok
    finishWire = encodeAmeClientFinish(clientDone.finish)
    ## The subject name is the most recognisable thing in a certificate. If
    ## it appeared in any record on the wire, an observer would learn who is
    ## connecting without breaking anything.
    subject = @[]
    for c in "private-server":
      subject.add(uint8(ord(c)))
    for wire in [helloWire, serverWire, finishWire]:
      i = 0
      while i + subject.len <= wire.len:
        if wire[i ..< i + subject.len] == subject:
          found = true
        i = i + 1
    check not found

  # {.testKind: tkUnit.}
  test "authority-authenticated handshake creates equal epochs":
    var
      p: Pair = newPair("example")
      client: AmeClientHandshake = beginAmeHandshake(42'u64, p.layout, p.tier)
      server = answerAmeHandshake(client.hello, [handshakePath(p.layout,
        p.tier)], p.auth, p.serverCert, p.serverKey)
      clientDone: AmeHandshakeResult = default(AmeHandshakeResult)
      serverDone: AmeHandshakeResult = default(AmeHandshakeResult)
      helloWire: ByteSeq = @[]
      serverWire: ByteSeq = @[]
      finishWire: ByteSeq = @[]
    check server.ok
    ## Every record makes a full round trip through its codec, so the test
    ## exercises the wire form and not just the in-memory objects.
    helloWire = encodeAmeClientHello(client.hello)
    client.hello = decodeAmeClientHello(helloWire)
    serverWire = encodeAmeServerHello(server.state.serverHello)
    server.state.serverHello = decodeAmeServerHello(p.layout, serverWire)
    clientDone = finishAmeHandshake(client, server.state.serverHello, p.auth,
      p.clientCert, p.clientKey, nowUnix)
    check clientDone.ok
    finishWire = encodeAmeClientFinish(clientDone.finish)
    clientDone.finish = decodeAmeClientFinish(finishWire)
    serverDone = acceptAmeHandshake(server.state, clientDone.finish,
      nowUnix)
    check serverDone.err == ""
    check serverDone.ok
    check clientDone.auth.current.epochId == 1'u32
    check clientDone.auth.sessionId == 42'u64
    check clientDone.auth.endpointRole == aerInitiator
    check serverDone.auth.sessionId == 42'u64
    check serverDone.auth.endpointRole == aerResponder
    check clientDone.auth.current.exchange.stackedSecrets[0] ==
      serverDone.auth.current.exchange.stackedSecrets[0]
    check clientDone.auth.current.transcriptSalt ==
      serverDone.auth.current.transcriptSalt
    check clientDone.peerTrust.subjectKeyId == "example-server"
    check serverDone.peerTrust.subjectKeyId == "example-client"
    check clientDone.peerTrust.serial == 22'u64
    check serverDone.peerTrust.serial == 11'u64
    helloWire.setLen(helloWire.len - 1)
    expect ValueError:
      discard decodeAmeClientHello(helloWire)

  # {.testKind: tkIntegration.}
  test "both sides start a working ratchet from the finished handshake":
    var
      p: Pair = newPair("ratchet")
      client: AmeClientHandshake = beginAmeHandshake(7'u64, p.layout, p.tier)
      server = answerAmeHandshake(client.hello, [handshakePath(p.layout,
        p.tier)], p.auth, p.serverCert, p.serverKey)
      clientDone: AmeHandshakeResult = default(AmeHandshakeResult)
      serverDone: AmeHandshakeResult = default(AmeHandshakeResult)
      clientSession: AmeSession = default(AmeSession)
      serverSession: AmeSession = default(AmeSession)
      frame: ByteSeq = @[]
      opened: Answer[AmePacket] = default(Answer[AmePacket])
    clientDone = finishAmeHandshake(client, server.state.serverHello, p.auth,
      p.clientCert, p.clientKey, nowUnix)
    serverDone = acceptAmeHandshake(server.state, clientDone.finish,
      nowUnix)
    check clientDone.ok and serverDone.ok
    clientSession = initAmeSession(clientDone.auth,
      peerTrust = clientDone.peerTrust)
    serverSession = initAmeSession(serverDone.auth,
      peerTrust = serverDone.peerTrust)
    frame = sealAmeFrame(clientSession, acrTcp, @[byte 1, 2, 3])
    opened = openAmeFrame(serverSession, acrTcp, frame)
    check opened.ok
    check opened.value.payload == @[byte 1, 2, 3]
    frame = sealAmeFrame(serverSession, acrTcp, @[byte 4, 5])
    opened = openAmeFrame(clientSession, acrTcp, frame)
    check opened.ok
    check opened.value.payload == @[byte 4, 5]

  # {.testKind: tkUnit.}
  test "the responder's tunables reach both endpoints and both blocks":
    var
      p: Pair = newPair("tunables")
      client: AmeClientHandshake = beginAmeHandshake(8'u64, p.layout, p.tier)
      wanted: AmeRuntimeParams = AmeRuntimeParams(authTagLen: aatl16,
        padding: apadBlock64)
      server = answerAmeHandshake(client.hello, [handshakePath(p.layout,
        p.tier)], p.auth, p.serverCert, p.serverKey, wanted)
      ## The control answers the SAME hello with the SAME identity, and
      ## differs from `server` in one thing only: it names no tunables, so
      ## it does not pad. A separately seeded pair would carry a different
      ## certificate and different key material, which is a different
      ## plaintext length before padding is reached at all -- see the note
      ## on the length comparison below.
      bareServer = answerAmeHandshake(client.hello,
        [handshakePath(p.layout, p.tier)], p.auth,
        p.serverCert, p.serverKey)
      clientDone: AmeHandshakeResult = default(AmeHandshakeResult)
      serverDone: AmeHandshakeResult = default(AmeHandshakeResult)
      clientSession: AmeSession = default(AmeSession)
      serverSession: AmeSession = default(AmeSession)
      frame: ByteSeq = @[]
      opened: Answer[AmePacket] = default(Answer[AmePacket])
    check server.ok and bareServer.ok
    ## The responder names the tunables; they travel in the clear so the
    ## client can open the sealed block, and the tag over that block covers
    ## them, so an edited byte breaks the handshake instead of downgrading it.
    check server.state.serverHello.params == wanted
    check server.state.serverHello.authTag.len == 16
    ## The identity block itself is padded, so a longer certificate does not
    ## announce itself by the size of the ciphertext holding it.
    check server.state.serverHello.sealed.len mod 64 == 0
    ## The unpadded block is NOT asserted to be a non-multiple of 64. Its
    ## length follows randomly generated certificate key material, so it
    ## lands on a multiple about one run in sixty-four -- which failed this
    ## test for a reason that had nothing to do with padding.
    ##
    ## The comparison below is only meaningful because `bareServer` answers
    ## the same hello with the same certificate and key. Rounding UP can
    ## only ever add bytes, so padded >= bare holds every run:
    ##
    ##   same plaintext P     padded   -> ceil(P/64)*64   >= P
    ##                        bare     -> P
    ##
    ## Against a separately seeded pair it did not hold. Two pairs carry
    ## two different certificates, so the two plaintexts differ before
    ## padding applies, and a padded 2496 against a bare 2503 failed this
    ## test roughly one run in eight while saying nothing about padding.
    check bareServer.state.serverHello.params.padding == apadNone
    check server.state.serverHello.params.padding == apadBlock64
    check server.state.serverHello.sealed.len >=
      bareServer.state.serverHello.sealed.len
    clientDone = finishAmeHandshake(client, server.state.serverHello, p.auth,
      p.clientCert, p.clientKey, nowUnix)
    check clientDone.ok
    check clientDone.finish.params == wanted
    check clientDone.finish.sealed.len mod 64 == 0
    serverDone = acceptAmeHandshake(server.state, clientDone.finish,
      nowUnix)
    check serverDone.ok
    ## Both first epochs carry the same tunables, which is what makes the
    ## frames below open at all.
    check clientDone.auth.current.params == wanted
    check serverDone.auth.current.params == wanted
    clientSession = initAmeSession(clientDone.auth,
      peerTrust = clientDone.peerTrust)
    serverSession = initAmeSession(serverDone.auth,
      peerTrust = serverDone.peerTrust)
    frame = sealAmeFrame(clientSession, acrTcp, @[byte 1, 2, 3])
    check (decodeAmeFrameHeader(frame).flags and ameFrameFlagPadded) != 0'u8
    opened = openAmeFrame(serverSession, acrTcp, frame)
    check opened.ok
    check opened.value.payload == @[byte 1, 2, 3]

  # {.testKind: tkRegression.}
  test "one broken authority algorithm is not enough to forge a certificate":
    var
      p: Pair = newPair("hybrid")
      forged: AmeIdentityCertificate = p.serverCert
      trust: AmePeerTrustResult = default(AmePeerTrustResult)
    check p.serverCert.authorityProofs.len == p.root.signingKeys.len
    check p.serverCert.authorityProofs.len >= 2
    ## Keep the first proof valid and destroy the second. An implementation
    ## that stopped after one good signature would accept this.
    forged.authorityProofs[1][0] = forged.authorityProofs[1][0] xor 0xFF'u8
    trust = verifyAmeIdentityCertificate(forged, p.root, nowUnix)
    check not trust.ok
    check trust.err == "certificate authority proof is invalid"
    ## Dropping the post-quantum half entirely must not work either.
    forged = p.serverCert
    forged.authorityProofs.setLen(1)
    trust = verifyAmeIdentityCertificate(forged, p.root, nowUnix)
    check not trust.ok
    check trust.err == "certificate proof count does not match the pinned root"

  # {.testKind: tkEdgeCase.}
  test "a revoked serial is refused while the same subject can be reissued":
    var
      p: Pair = newPair("revoke")
      replacement: AmeIdentityCertificate = default(AmeIdentityCertificate)
      trust: AmePeerTrustResult = default(AmePeerTrustResult)
    trust = verifyAmeIdentityCertificate(p.serverCert, p.root, nowUnix,
      [22'u64])
    check not trust.ok
    check trust.err == "certificate serial is revoked"
    ## Revocation names the certificate, not the holder, so the same subject
    ## gets a fresh one and carries on.
    replacement = issueAmeIdentityCertificate(p.authority, p.serverKey,
      23'u64, validFrom, validUntil)
    trust = verifyAmeIdentityCertificate(replacement, p.root, nowUnix,
      [22'u64])
    check trust.ok
    check trust.subjectKeyId == "revoke-server"

  # {.testKind: tkEdgeCase.}
  test "certificate validity and a wildly wrong clock both fail closed":
    var
      p: Pair = newPair("clock")
      trust: AmePeerTrustResult = default(AmePeerTrustResult)
    trust = verifyAmeIdentityCertificate(p.serverCert, p.root, 50'i64)
    check not trust.ok
    check trust.err == "identity is outside its validity period"
    trust = verifyAmeIdentityCertificate(p.serverCert, p.root, 5000'i64)
    check not trust.ok
    ## A clock a year out of step does not get to guess. It is refused as
    ## unusable rather than silently accepting or rejecting everything.
    trust = verifyAmeIdentityCertificate(p.serverCert, p.root,
      validUntil + ameMaxCertificateSkewSeconds + 1'i64)
    check not trust.ok
    check trust.err ==
      "local clock is too far outside the identity validity window"
    trust = verifyAmeIdentityCertificate(p.serverCert, p.root, 0'i64)
    check not trust.ok

  # {.testKind: tkUnit.}
  test "a pinned identity expires like any other":
    var
      identity: AmeIdentityKey = initAmeIdentityKey("pinned-peer")
      descriptor: AmeIdentityCertificate = pinnedIdentityDescriptor(identity,
        validFrom, validUntil)
      pin: AmePinnedPeerIdentity = pinnedPeerIdentity(identity)
      trust: AmePeerTrustResult = default(AmePeerTrustResult)
    trust = verifyPinnedPeerIdentity(descriptor, pin, nowUnix)
    check trust.ok
    check trust.authority == "pinned-peer"
    trust = verifyPinnedPeerIdentity(descriptor, pin, validUntil + 1'i64)
    check not trust.ok
    check trust.err == "identity is outside its validity period"
    expect ValueError:
      discard pinnedIdentityDescriptor(identity, 500'i64, 100'i64)

  # {.testKind: tkUnit.}
  test "reciprocal public-key pins authenticate the complete handshake":
    var
      clientKey: AmeIdentityKey = initAmeIdentityKey("pin-client")
      serverKey: AmeIdentityKey = initAmeIdentityKey("pin-server")
      clientDesc: AmeIdentityCertificate = pinnedIdentityDescriptor(clientKey,
        validFrom, validUntil)
      serverDesc: AmeIdentityCertificate = pinnedIdentityDescriptor(serverKey,
        validFrom, validUntil)
      clientPin: AmePinnedPeerIdentity = pinnedPeerIdentity(clientKey)
      serverPin: AmePinnedPeerIdentity = pinnedPeerIdentity(serverKey)
      layout: AmeSuiteLayout = handshakeLayout()
      tier: AmeMaskTier = handshakeTier(layout)
      client: AmeClientHandshake = beginAmeHandshake(9'u64, layout, tier,
        a = initAmePinnedAuthentication(serverPin))
      server = answerAmeHandshake(client.hello, [handshakePath(layout, tier)],
        initAmePinnedAuthentication(clientPin), serverDesc, serverKey)
      clientDone: AmeHandshakeResult = default(AmeHandshakeResult)
      serverDone: AmeHandshakeResult = default(AmeHandshakeResult)
    check server.ok
    clientDone = finishAmeHandshake(client, server.state.serverHello,
      initAmePinnedAuthentication(serverPin), clientDesc, clientKey, nowUnix)
    check clientDone.err == ""
    check clientDone.ok
    serverDone = acceptAmeHandshake(server.state, clientDone.finish,
      nowUnix)
    check serverDone.ok
    check clientDone.peerTrust.authority == "pinned-peer"
    check serverDone.peerTrust.subjectKeyId == "pin-client"
    check clientDone.auth.current.transcriptSalt ==
      serverDone.auth.current.transcriptSalt

  # {.testKind: tkEdgeCase.}
  test "the wrong pin and a mixed-up trust mode both fail closed":
    var
      clientKey: AmeIdentityKey = initAmeIdentityKey("mix-client")
      serverKey: AmeIdentityKey = initAmeIdentityKey("mix-server")
      otherKey: AmeIdentityKey = initAmeIdentityKey("mix-server")
      clientDesc: AmeIdentityCertificate = pinnedIdentityDescriptor(clientKey,
        validFrom, validUntil)
      serverDesc: AmeIdentityCertificate = pinnedIdentityDescriptor(serverKey,
        validFrom, validUntil)
      wrongPin: AmePinnedPeerIdentity = pinnedPeerIdentity(otherKey)
      layout: AmeSuiteLayout = handshakeLayout()
      tier: AmeMaskTier = handshakeTier(layout)
      client: AmeClientHandshake = beginAmeHandshake(9'u64, layout, tier,
        a = initAmePinnedAuthentication(wrongPin))
      clientPin: AmePinnedPeerIdentity = pinnedPeerIdentity(clientKey)
      server = answerAmeHandshake(client.hello, [handshakePath(layout, tier)],
        initAmePinnedAuthentication(clientPin), serverDesc, serverKey)
      clientDone: AmeHandshakeResult = default(AmeHandshakeResult)
      certified: Pair = newPair("mixed")
    ## Same subject name, different keys. The name is not what is checked.
    clientDone = finishAmeHandshake(client, server.state.serverHello,
      initAmePinnedAuthentication(wrongPin), clientDesc, clientKey, nowUnix)
    check not clientDone.ok
    check clientDone.err == "peer identity does not match the pinned public key"
    ## An unsigned pinned descriptor offered where a certificate is required.
    check not verifyAmeIdentityCertificate(serverDesc, certified.root,
      nowUnix).ok
    ## A signed certificate offered where a direct pin is required.
    check not verifyPinnedPeerIdentity(certified.serverCert,
      pinnedPeerIdentity(certified.serverKey), nowUnix).ok

  # {.testKind: tkRegression.}
  test "tampering anywhere in the server hello fails closed":
    var
      p: Pair = newPair("tamper")
      client: AmeClientHandshake = beginAmeHandshake(3'u64, p.layout, p.tier)
      server = answerAmeHandshake(client.hello, [handshakePath(p.layout,
        p.tier)], p.auth, p.serverCert, p.serverKey)
      saved: AmeClientHandshake = client
      hello: AmeServerHello = default(AmeServerHello)
      done: AmeHandshakeResult = default(AmeHandshakeResult)
    hello = server.state.serverHello
    hello.nonce[0] = hello.nonce[0] xor 0x01'u8
    client = saved
    done = finishAmeHandshake(client, hello, p.auth, p.clientCert,
      p.clientKey, nowUnix)
    check not done.ok
    hello = server.state.serverHello
    hello.sealed[0] = hello.sealed[0] xor 0x01'u8
    client = saved
    done = finishAmeHandshake(client, hello, p.auth, p.clientCert,
      p.clientKey, nowUnix)
    check not done.ok
    hello = server.state.serverHello
    hello.authTag[0] = hello.authTag[0] xor 0x01'u8
    client = saved
    done = finishAmeHandshake(client, hello, p.auth, p.clientCert,
      p.clientKey, nowUnix)
    check not done.ok

  # {.testKind: tkIntegration, covers: "ameLayoutFitsInside".}
  test "a client layout that fits inside the offered one is accepted":
    ## The server offers more than the client lists; the session runs the
    ## client's layout. Order and the server's own tier play no part.
    var
      p: Pair = newPair("fits")
      offered: AmeSuiteLayout = defaultAmeLayout(
        [akaX25519, akaMlKem768, akaFireSaber])
      client: AmeClientHandshake = beginAmeHandshake(5'u64, p.layout, p.tier)
      server = answerAmeHandshake(client.hello,
        [handshakePath(offered, fullAmeMaskTier(offered))], p.auth,
        p.serverCert, p.serverKey)
    check server.ok

  # {.testKind: tkEdgeCase, covers: "ameLayoutFitsInside".}
  test "a layout naming an algorithm the server does not offer is refused":
    var
      p: Pair = newPair("policy")
      offered: AmeSuiteLayout = defaultAmeLayout([akaX25519])
      client: AmeClientHandshake = beginAmeHandshake(5'u64, p.layout, p.tier)
      server = answerAmeHandshake(client.hello,
        [handshakePath(offered, fullAmeMaskTier(offered))], p.auth,
        p.serverCert, p.serverKey)
    check not server.ok
    check server.err ==
      "client AME layout lists an algorithm this side does not offer"

  # {.testKind: tkEdgeCase, covers: "ameTierPolicyError".}
  test "a selection below the server's post-quantum minimum is refused":
    ## Layout [FireSaber, X25519] in wire-id order: 0b01000000 switches on
    ## X25519 alone, which keeps no post-quantum KEM.
    var
      p: Pair = newPair("minimum")
      saved: BifrostConfig = currentBifrostConfig()
      strict: BifrostConfig = currentBifrostConfig()
      classicOnly: AmeMaskTier = handshakeTier(p.layout, 0b01000000'u8)
      client: AmeClientHandshake = beginAmeHandshake(5'u64, p.layout,
        classicOnly)
      server: tuple[ok: bool, state: AmeServerHandshake, err: string] = (
        ok: false, state: default(AmeServerHandshake), err: "")
    strict.ameMinPqKems = 1
    applyBifrostConfig(strict)
    server = answerAmeHandshake(client.hello, [handshakePath(p.layout,
      p.tier)], p.auth, p.serverCert,
      p.serverKey)
    applyBifrostConfig(saved)
    check not server.ok
    check server.err.contains("requires 1")

  # {.testKind: tkEdgeCase.}
  test "a zero session id is refused rather than raising":
    var
      p: Pair = newPair("zero")
      client: AmeClientHandshake = beginAmeHandshake(5'u64, p.layout, p.tier)
      server: tuple[ok: bool, state: AmeServerHandshake, err: string] =
        default(tuple[ok: bool, state: AmeServerHandshake, err: string])
    client.hello.sessionId = 0'u64
    server = answerAmeHandshake(client.hello, [handshakePath(p.layout,
      p.tier)], p.auth, p.serverCert, p.serverKey)
    check not server.ok
    check server.err == "client hello shape is invalid"
    expect ValueError:
      discard beginAmeHandshake(0'u64, p.layout, p.tier)

  # {.testKind: tkUnit.}
  test "the finish erases the handshake secrets it consumed":
    var
      p: Pair = newPair("erase")
      client: AmeClientHandshake = beginAmeHandshake(8'u64, p.layout, p.tier)
      server = answerAmeHandshake(client.hello, [handshakePath(p.layout,
        p.tier)], p.auth, p.serverCert, p.serverKey)
      clientDone: AmeHandshakeResult = default(AmeHandshakeResult)
      serverDone: AmeHandshakeResult = default(AmeHandshakeResult)
    check client.secretKeys.len > 0
    clientDone = finishAmeHandshake(client, server.state.serverHello, p.auth,
      p.clientCert, p.clientKey, nowUnix)
    check clientDone.ok
    check client.secretKeys.len == 0
    check client.hello.sessionId == 0'u64
    serverDone = acceptAmeHandshake(server.state, clientDone.finish,
      nowUnix)
    check serverDone.ok
    check server.state.sharedSecrets.len == 0

suite "AME anti-flood cookie":
  # {.testKind: tkUnit.}
  test "a cookie only verifies for the address it was minted for":
    var
      p: Pair = newPair("cookie")
      secret: AmeCookieSecret = initAmeCookieSecret()
      here: ByteSeq = @[byte 10, 0, 0, 1]
      elsewhere: ByteSeq = @[byte 10, 0, 0, 2]
      client: AmeClientHandshake = beginAmeHandshake(4'u64, p.layout, p.tier)
      cookie: ByteSeq = @[]
      retried: AmeClientHandshake = default(AmeClientHandshake)
    check not ameCookieValid(secret, here, nowUnix, client.hello.sessionId,
      client.hello.cookie)
    cookie = issueAmeCookie(secret, here, nowUnix, client.hello.sessionId)
    retried = beginAmeHandshake(4'u64, p.layout, p.tier, 1'u32, cookie)
    check ameCookieValid(secret, here, nowUnix, retried.hello.sessionId,
      retried.hello.cookie)
    ## Wrong address, too late, wrong secret, edited bytes: four ways to be
    ## refused, and the caller is told apart from none of them, because every
    ## one means the same thing -- do the cheap retry, not the expensive work.
    check not ameCookieValid(secret, elsewhere, nowUnix,
      retried.hello.sessionId, retried.hello.cookie)
    check not ameCookieValid(secret, here,
      nowUnix + ameCookieLifetimeSeconds + 1'i64, retried.hello.sessionId,
      retried.hello.cookie)
    check not ameCookieValid(initAmeCookieSecret(), here, nowUnix,
      retried.hello.sessionId, retried.hello.cookie)
    ## The session id is bound in, so a cookie cannot be carried to another.
    check not ameCookieValid(secret, here, nowUnix, 5'u64,
      retried.hello.cookie)
    retried.hello.cookie[9] = retried.hello.cookie[9] xor 0xFF'u8
    check not ameCookieValid(secret, here, nowUnix, retried.hello.sessionId,
      retried.hello.cookie)

suite "AME handshake transport":
  # {.testKind: tkUnit.}
  test "AM1P proof binds the provisioned identity and transcript":
    var
      secret: ByteSeq = newSeq[byte](32)
      auth: AmeAuthentication = default(AmeAuthentication)
      transcript: ByteSeq = @[byte 1, 2, 3]
      proof: ByteSeq = default(ByteSeq)
      altered: ByteSeq = default(ByteSeq)
    for i in 0 ..< secret.len:
      secret[i] = byte(i + 1)
    auth = initAmePskAuthentication("peer-a", secret)
    proof = amePskTranscriptProof(auth, apdResponder, transcript)
    check verifyAmePskTranscript(auth, apdResponder, transcript, proof)
    altered = transcript & @[byte 4]
    check not verifyAmePskTranscript(auth, apdResponder, altered, proof)
    ## The other end's proof over the same bytes is a different tag, so one
    ## can never be replayed in place of the other.
    check not verifyAmePskTranscript(auth, apdInitiator, transcript, proof)
    check amePskTranscriptProof(auth, apdInitiator, transcript) != proof
    auth.pskId = "peer-b"
    check not verifyAmePskTranscript(auth, apdResponder, transcript, proof)
    clearAmeAuthentication(auth)
    check auth.psk.len == 0


  ## The test that was missing. Everything above only exercised the proof
  ## helper on its own, which is why a client that read the server's block
  ## before opening it went unnoticed.
  # {.testKind: tkRegression.}
  test "a complete AM1P handshake runs with no certificate on either side":
    var
      secret: ByteSeq = pskSecret(1)
      auth: AmeAuthentication = initAmePskAuthentication("site-a", secret)
      layout: AmeSuiteLayout = handshakeLayout()
      tier: AmeMaskTier = handshakeTier(layout)
      client: AmeClientHandshake = beginAmeHandshake(71'u64, layout, tier,
        a = auth)
      server = answerAmeHandshake(client.hello, [handshakePath(layout, tier)],
        auth)
      clientDone: AmeHandshakeResult = default(AmeHandshakeResult)
      serverDone: AmeHandshakeResult = default(AmeHandshakeResult)
    check server.err == ""
    check server.ok
    clientDone = finishAmeHandshake(client, server.state.serverHello, auth)
    check clientDone.err == ""
    check clientDone.ok
    serverDone = acceptAmeHandshake(server.state, clientDone.finish)
    check serverDone.err == ""
    check serverDone.ok
    ## Both sides agreed the same epoch, and both name the mode they ran.
    check clientDone.auth.current.transcriptSalt ==
      serverDone.auth.current.transcriptSalt
    check clientDone.peerTrust.mode == am1p
    check serverDone.peerTrust.mode == am1p
    check clientDone.peerTrust.subjectKeyId == "site-a"
    check clientDone.auth.authenticationMode == am1p
    ## No signature key was involved anywhere.
    check clientDone.auth.peerSignaturePublicKeys.len == 0
    check serverDone.auth.peerSignaturePublicKeys.len == 0
    ## The binder is derived, shared, and is not the secret. It is what the
    ## provisioned secret does after the handshake: it goes into every key.
    ## Both sides must reach the same one or nothing they seal will open.
    check clientDone.auth.exchangeBinder.len == 32
    check clientDone.auth.exchangeBinder == serverDone.auth.exchangeBinder
    check clientDone.auth.exchangeBinder != secret


  # {.testKind: tkRegression, covers: "exchangeBinderKey", pins: "a certificate handshake must not invent a provisioned secret it was never given".}
  test "a mode with no provisioned secret carries no binder":
    ## AM1A and AM1S are trusted through signatures, not through a secret
    ## shared beforehand. There is nothing for them to bind, and inventing
    ## something would be worse than nothing: it would look like protection
    ## while resting on values both sides already send in the clear.
    var
      p: Pair = newPair("binder-absent")
      client: AmeClientHandshake = beginAmeHandshake(72'u64, p.layout, p.tier)
      server = answerAmeHandshake(client.hello, [handshakePath(p.layout,
        p.tier)], p.auth, p.serverCert, p.serverKey)
      clientDone: AmeHandshakeResult = default(AmeHandshakeResult)
      serverDone: AmeHandshakeResult = default(AmeHandshakeResult)
    check server.ok
    clientDone = finishAmeHandshake(client, server.state.serverHello, p.auth,
      p.clientCert, p.clientKey, nowUnix)
    check clientDone.ok
    serverDone = acceptAmeHandshake(server.state, clientDone.finish,
      nowUnix)
    check serverDone.ok
    check clientDone.auth.authenticationMode == am1a
    check clientDone.auth.exchangeBinder.len == 0
    check serverDone.auth.exchangeBinder.len == 0
    ## Which changes nothing about the two sides agreeing: the stack they
    ## build from the exchange alone is still the same on both.
    check clientDone.auth.current.exchange.stackedSecrets[0] ==
      serverDone.auth.current.exchange.stackedSecrets[0]
  # {.testKind: tkEdgeCase.}
  test "a wrong shared secret, a wrong name, and a mode mismatch fail closed":
    var
      auth: AmeAuthentication = initAmePskAuthentication("site-a",
        pskSecret(1))
      wrongSecret: AmeAuthentication = initAmePskAuthentication("site-a",
        pskSecret(9))
      wrongName: AmeAuthentication = initAmePskAuthentication("site-b",
        pskSecret(1))
      layout: AmeSuiteLayout = handshakeLayout()
      tier: AmeMaskTier = handshakeTier(layout)
      client: AmeClientHandshake = beginAmeHandshake(72'u64, layout, tier,
        a = auth)
      saved: AmeClientHandshake = client
      server = answerAmeHandshake(client.hello, [handshakePath(layout, tier)],
        auth)
      done: AmeHandshakeResult = default(AmeHandshakeResult)
      certified: Pair = newPair("am1p-mismatch")
      certClient: AmeClientHandshake = beginAmeHandshake(73'u64,
        certified.layout, certified.tier)
      certServer: tuple[ok: bool, state: AmeServerHandshake, err: string] =
        default(tuple[ok: bool, state: AmeServerHandshake, err: string])
    check server.ok
    ## A peer holding a different secret cannot open the block at all -- the
    ## binder went into the key schedule, so this fails before any proof.
    client = saved
    done = finishAmeHandshake(client, server.state.serverHello, wrongSecret)
    check not done.ok
    check done.err == "server identity block failed authentication"
    ## The right secret under the wrong name opens nothing either.
    client = saved
    done = finishAmeHandshake(client, server.state.serverHello, wrongName)
    check not done.ok
    ## A responder running AM1P refuses a hello that asked for AM1A.
    certServer = answerAmeHandshake(certClient.hello,
      [handshakePath(certified.layout, certified.tier)], auth)
    check not certServer.ok
    check certServer.err ==
      "client asked for an authentication mode this side does not run"

  # {.testKind: tkRegression.}
  test "AM1P rotates an epoch with no signature keys to sign with":
    var
      auth: AmeAuthentication = initAmePskAuthentication("rotate",
        pskSecret(3))
      layout: AmeSuiteLayout = handshakeLayout()
      tier: AmeMaskTier = handshakeTier(layout)
      client: AmeClientHandshake = beginAmeHandshake(74'u64, layout, tier,
        a = auth)
      server = answerAmeHandshake(client.hello, [handshakePath(layout, tier)],
        auth)
      clientDone: AmeHandshakeResult = default(AmeHandshakeResult)
      serverDone: AmeHandshakeResult = default(AmeHandshakeResult)
      a: AmeSession = default(AmeSession)
      b: AmeSession = default(AmeSession)
      offer: AmeExchangeOffer = default(AmeExchangeOffer)
      reply: AmeExchangeReply = default(AmeExchangeReply)
      frame: ByteSeq = @[]
      opened: Answer[AmePacket] = default(Answer[AmePacket])
      commit: FomkeUpgradeCommit = default(FomkeUpgradeCommit)
    check server.ok
    clientDone = finishAmeHandshake(client, server.state.serverHello, auth)
    serverDone = acceptAmeHandshake(server.state, clientDone.finish)
    check clientDone.ok and serverDone.ok
    a = initAmeSession(clientDone.auth, handshakePath(layout, tier), 74'u64,
      peerTrust = clientDone.peerTrust)
    b = initAmeSession(serverDone.auth, handshakePath(layout, tier), 74'u64,
      peerTrust = serverDone.peerTrust)
    ## An offer and a reply proved by the frame tag: no proof bytes at all.
    offer = beginAmeSessionExchange(a, initAmeExchangeRequest(layout.kems,
      tier, tier.masks[afKem]))
    check offer.signatures.len == 0
    reply = answerAmeSessionExchange(b, offer)
    stageAmeSessionFomkeUpgrade(b)
    finishAmeSessionExchange(a, reply)
    commit = a.fomke.pending.commit
    confirmFomkeUpgrade(a.fomke, commit)
    confirmAmeSessionExchange(b, offer.requestId,
      b.pendingIncoming.candidate.epochId, reply.request.targetTier, commit)
    check a.auth.current.epochId == 2'u32
    check b.auth.current.epochId == 2'u32
    ## And the rotated epoch still carries traffic both ways.
    frame = sealAmeFrame(a, acrTcp, @[byte 5, 6, 7])
    opened = openAmeFrame(b, acrTcp, frame)
    check opened.ok
    check opened.value.payload == @[byte 5, 6, 7]
    ## Proof bytes the frame-proved offer should not carry are refused.
    offer = beginAmeSessionExchange(a, initAmeExchangeRequest(layout.kems,
      tier, tier.masks[afKem]))
    offer.signatures = @[newSeq[byte](32)]
    expect ValueError:
      discard answerAmeSessionExchange(b, offer)
  # {.testKind: tkRegression.}
  test "authentication mode is carried in and bound to the hello":
    var
      p: Pair = newPair("mode-wire")
      auth: AmeAuthentication = initAmePskAuthentication("mode-wire",
        pskSecret(4))
      h: AmeClientHandshake = beginAmeHandshake(91'u64, p.layout, p.tier,
        a = auth)
      encoded: ByteSeq = encodeAmeClientHello(h.hello)
      decoded: AmeClientHello = decodeAmeClientHello(encoded)
      edited: AmeClientHello = default(AmeClientHello)
    check decoded.mode == atmPreSharedKey
    ## A sealed hello has to be opened before its transcript exists.
    check openAmeHelloOffer(decoded, auth).ok
    check clientHelloSubject(decoded) == clientHelloSubject(h.hello)
    ## Editing the mode changes the record, AND the sealed offer no longer
    ## opens: the mode byte is under the seal's tag.
    edited = decoded
    edited.mode = atmPreSharedPinned
    check clientHelloSubject(edited) != clientHelloSubject(h.hello)
    check not openAmeHelloOffer(edited, auth).ok

  # {.testKind: tkEdgeCase.}
  test "records ride ordinary AME frames and refuse to arrive out of order":
    var
      p: Pair = newPair("transport")
      client: AmeClientHandshake = beginAmeHandshake(77'u64, p.layout, p.tier)
      frame: ByteSeq = encodeAmeClientHelloFrame(client.hello)
      decoded: AmeHandshakeFrame = decodeAmeHandshakeFrame(frame)
      retry: AmeHelloRetry = default(AmeHelloRetry)
    check decoded.kind == ampkClientHello
    check decoded.sessionId == 77'u64
    check decoded.step == ameHandshakeStepHello
    check decodeAmeClientHello(decoded.record).sessionId == 77'u64
    requireHandshakeFrame(decoded, ampkClientHello, ameHandshakeStepHello)
    ## A record that shows up where a different one belongs is refused before
    ## it is even parsed.
    expect ValueError:
      requireHandshakeFrame(decoded, ampkServerHello,
        ameHandshakeStepServerHello)
    expect ValueError:
      requireHandshakeFrame(decoded, ampkClientHello,
        ameHandshakeStepRetriedHello)
    expect ValueError:
      requireHandshakeFrame(decoded, ampkClientHello,
        ameHandshakeStepHello, 78'u64)
    retry.sessionId = 77'u64
    retry.cookie = newSeq[byte](40)
    decoded = decodeAmeHandshakeFrame(encodeAmeHelloRetryFrame(retry))
    check decoded.kind == ampkHelloRetry
    check decoded.step == ameHandshakeStepRetry
    ## A lane-data frame is not a handshake record and must not be read as one.
    expect ValueError:
      discard decodeAmeHandshakeFrame(encodeAmeFrame(ampkLaneData,
        amcUserdata, 0'u8, 1'u64, 0'u32, 0'u32, 0'u32,
        @[byte 1, 2, 3]))

suite "AME secure package":
  # {.testKind: tkUnit.}
  test "an authenticated package repairs loss and restores plaintext":
    var
      p: Pair = newPair("package")
      client: AmeClientHandshake = beginAmeHandshake(99'u64, p.layout, p.tier)
      server = answerAmeHandshake(client.hello, [handshakePath(p.layout,
        p.tier)], p.auth, p.serverCert, p.serverKey)
      sender: AmeHandshakeResult = default(AmeHandshakeResult)
      receiver: AmeHandshakeResult = default(AmeHandshakeResult)
      plaintext: ByteSeq = newSeq[byte](20_000)
      plan: AmeSecurePackagePlan = default(AmeSecurePackagePlan)
      packageReceiver: DacPackageReceiver = default(DacPackageReceiver)
      repairReport: Answer[seq[uint16]] = default(Answer[seq[uint16]])
      hint: DacRepairHint = default(DacRepairHint)
      exactRepairs: seq[DacShard] = @[]
      packageResult: DacPackageResult = default(DacPackageResult)
      restored: AmeSecurePackageResult = default(AmeSecurePackageResult)
      i: int = 0
    while i < plaintext.len:
      plaintext[i] = uint8(i mod 251)
      i = i + 1
    sender = finishAmeHandshake(client, server.state.serverHello, p.auth,
      p.clientCert, p.clientKey, nowUnix)
    receiver = acceptAmeHandshake(server.state, sender.finish, nowUnix)
    check sender.ok and receiver.ok
    plan = planAmeSecurePackage(sender.auth, 55'u64, plaintext,
      dacDefaultsFor(dscCleanLan))
    packageReceiver = initDacPackageReceiver(plan.package.manifest)
    for chunk in plan.package.chunks:
      if chunk.index notin {1'u16, 3'u16}:
        packageReceiver.acceptDacPackageChunk(chunk)
    ## The report says WHY it refused, not just that it did: two chunks are
    ## gone and one XOR shard rebuilds exactly one.
    repairReport = packageReceiver.repairGroup(plan.package.repairs[0])
    check not repairReport.ok
    check repairReport.err == "DAC xor repair cannot rebuild 2 losses"
    check repairReport.value.len == 0
    hint = packageReceiver.buildDacRepairHint()
    exactRepairs = answerDacRepairHint(plan.package, hint)
    for repair in exactRepairs:
      packageReceiver.acceptDacRepairChunk(repair)
    packageResult = finishDacPackage(packageReceiver)
    check packageResult.ok
    check packageResult.commit.status == dcsCommittedWithRepair
    restored = finishAmeSecurePackage(receiver.auth, packageReceiver,
      plan.compression)
    check restored.err == ""
    check restored.ok
    check restored.payload == plaintext
    check restored.status == dcsCommittedWithRepair

  # {.testKind: tkUnit.}
  test "compression is off by default and must be asked for by name":
    var
      plaintext: ByteSeq = newSeq[byte](10_000)
      plain: AmeCompressionPolicy = defaultAmeCompressionPolicy()
      squeezed: AmeCompressionPolicy = compressedAmeCompressionPolicy()
      encoded: ByteSeq = @[]
      decoded: ByteSeq = @[]
    for i in 0 ..< plaintext.len:
      plaintext[i] = if i < 5000: 4'u8 else: 8'u8
    ## Compressing before encrypting leaks: the ciphertext length reveals how
    ## well the plaintext compressed. So the default policy does not.
    check plain.algorithm == aczNone
    check plain.padding == apadNone
    encoded = encodeAmeCompressed(plaintext, plain)
    check encoded[4] == uint8(ord(aczNone))
    check encoded[5] == uint8(ord(apadNone))
    check decodeAmeCompressed(encoded, plain) == plaintext
    encoded = encodeAmeCompressed(plaintext, squeezed)
    check encoded[4] == uint8(ord(aczEirRle))
    check encoded.len < plaintext.len
    decoded = decodeAmeCompressed(encoded, squeezed)
    check decoded == plaintext

  # {.testKind: tkUnit.}
  test "compressing forces padding, whatever the policy asked for":
    var
      plaintext: ByteSeq = newSeq[byte](3000)
      squeezed: AmeCompressionPolicy = compressedAmeCompressionPolicy()
      unpaddedRequest: AmeCompressionPolicy = compressedAmeCompressionPolicy()
      padded: AmeCompressionPolicy = paddedAmeCompressionPolicy()
      plain: AmeCompressionPolicy = defaultAmeCompressionPolicy()
      encoded: ByteSeq = @[]
      other: ByteSeq = @[]
      i: int = 0
    while i < plaintext.len:
      plaintext[i] = if i < 1500: 4'u8 else: 8'u8
      i = i + 1
    ## Asking for compression without padding is not a choice a caller gets
    ## to make: the length leak is what padding is there to blunt, so it goes
    ## on regardless.
    unpaddedRequest.padding = apadNone
    encoded = encodeAmeCompressed(plaintext, unpaddedRequest)
    check encoded[5] == uint8(ord(apadBlock64))
    check encoded.len mod 64 == 0
    check decodeAmeCompressed(encoded, unpaddedRequest) == plaintext
    check decodeAmeCompressed(encoded, squeezed) == plaintext
    ## Padding without compression is a choice, and it hides the size of a
    ## stored package that would otherwise identify itself by length.
    encoded = encodeAmeCompressed(newSeq[byte](10), padded)
    other = encodeAmeCompressed(newSeq[byte](40), padded)
    check encoded.len == other.len
    check encoded.len mod 64 == 0
    check decodeAmeCompressed(encoded, padded) == newSeq[byte](10)
    ## An envelope padded by one policy does not open under a policy that
    ## expects none, and the other way round.
    expect ValueError:
      discard decodeAmeCompressed(encoded, plain)
    expect ValueError:
      discard decodeAmeCompressed(encodeAmeCompressed(@[byte 1, 2], plain),
        padded)

  # {.testKind: tkUnit.}
  test "one missing chunk is recovered from the group XOR shard":
    var
      data: ByteSeq = newSeq[byte](5000)
      plan: DacPackagePlan = default(DacPackagePlan)
      receiver: DacPackageReceiver = default(DacPackageReceiver)
      outcome: DacPackageResult = default(DacPackageResult)
      i: int = 0
    while i < data.len:
      data[i] = uint8(i mod 251)
      i = i + 1
    plan = planDacPackage(8'u64, data, dacDefaultsFor(dscCleanLan))
    receiver = initDacPackageReceiver(plan.manifest)
    for chunk in plan.chunks:
      if chunk.index != 2'u16:
        receiver.acceptDacPackageChunk(chunk)
    check receiver.repairGroup(plan.repairs[0]).ok
    outcome = finishDacPackage(receiver)
    check outcome.ok
    check outcome.payload == data

  # {.testKind: tkEdgeCase.}
  test "decompression bomb metadata is rejected before Eir decode":
    ## One encoded byte claiming to expand to 65536. The claim is checked
    ## against the policy's expansion limit before Eir is handed anything.
    var
      envelope: ByteSeq = @[byte 'E', byte 'I', byte 'R', byte '1',
        byte ord(aczEirRle), byte ord(apadBlock64),
        0, 0, 1, 0,
        1, 0, 0, 0,
        0]
    envelope = padAmeMessage(envelope, apadBlock64)
    expect ValueError:
      discard decodeAmeCompressed(envelope,
        compressedAmeCompressionPolicy())

  # {.testKind: tkEdgeCase.}
  test "authority root construction rejects incomplete pinning material":
    expect ValueError:
      discard initAmeAuthorityRoot("", [AmeIdentitySigningKey(
        algorithm: asaEd25519, publicKey: @[byte 1])])
    expect ValueError:
      discard initAmeAuthorityRoot("root", [])
    expect ValueError:
      discard initAmeAuthorityRoot("root", [AmeIdentitySigningKey(
        algorithm: asaEd25519, publicKey: @[])])

suite "a half-built authentication must not authenticate anybody":
  ## `AmeAuthentication` is one object now, so a caller can reach a handshake
  ## call with a default-constructed one. Its `mode` is the first enum value,
  ## `atmAuthorityCertificate`, which is exactly the case where forgetting to
  ## fill it in must not quietly succeed.
  # {.testKind: tkEdgeCase.}
  test "a default authentication refuses the peer instead of trusting it":
    var
      p: Pair = newPair("failclosed")
      empty: AmeAuthentication = default(AmeAuthentication)
      client: AmeClientHandshake = beginAmeHandshake(81'u64, p.layout, p.tier)
      server = answerAmeHandshake(client.hello, [handshakePath(p.layout,
        p.tier)], p.auth, p.serverCert, p.serverKey)
      done: AmeHandshakeResult = default(AmeHandshakeResult)
    check server.ok
    check empty.mode == atmAuthorityCertificate
    done = finishAmeHandshake(client, server.state.serverHello, empty,
      p.clientCert, p.clientKey, nowUnix)
    check not done.ok
    check done.err == "pinned authority root is incomplete"

  # {.testKind: tkEdgeCase.}
  test "each constructor refuses material it cannot judge with":
    ## A short secret is the dangerous one: it would still produce a tag, and
    ## the tag would still verify between two peers who share it.
    expect ValueError:
      discard initAmePskAuthentication("id", newSeq[byte](15))
    expect ValueError:
      discard initAmePskAuthentication("", newSeq[byte](32))
    expect ValueError:
      discard initAmeCertificateAuthentication(default(AmeAuthorityRoot))
    expect ValueError:
      discard initAmePinnedAuthentication(default(AmePinnedPeerIdentity))
