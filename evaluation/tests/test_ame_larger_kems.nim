## -------------------------------------------------------------------------
## AME Larger KEMs <- wire ids 0x10..0x18, full handshakes, and DAC sharding
## -------------------------------------------------------------------------
##
## Every 2x and 4x lattice KEM slot (NTRU-1229, ML-KEM-2048/4096, Saber-8/16,
## Frodo-2688/5376 AES and SHAKE) must survive:
##
##   layout codec     wire ids 0x10..0x18 round-trip, out-of-order / 0x19 fail
##   AM1A handshake   client hello -> server answer -> finish -> sealed frames
##   DAC sharding     a ~100 KB combined 4x hello shards and reassembles cleanly

import std/[times, unittest]

import ../../src/protocols/types
import ../../src/protocols/ame/types
import ../../src/protocols/ame/level1/algorithms
import ../../src/protocols/ame/level1/exchange_paths
import ../../src/protocols/ame/level1/exchange_wire
import ../../src/protocols/ame/level1/suites
import ../../src/protocols/ame/level1/path_triggers
import ../../src/protocols/ame/level1/signatures
import ../../src/protocols/ame/level2/framing
import ../../src/protocols/ame/level3/handshake
import ../../src/protocols/ame/level3/handshake_cookie
import ../../src/protocols/ame/level3/handshake_wire
import ../../src/protocols/ame/level3/handshake_transport
import ../../src/protocols/ame/level3/handshake_package
import runePragmas

const
  nowUnix: int64 = 500'i64
  validFrom: int64 = 100'i64
  validUntil: int64 = 1000'i64
  allLargerKems: array[13, AmeKemAlgorithm] = [
    akaNtruHps40961229,
    akaMlKem2048,
    akaMlKem4096,
    akaSaber8,
    akaSaber16,
    akaFrodo2688Aes,
    akaFrodo5376Aes,
    akaFrodo2688Shake,
    akaFrodo5376Shake,
    akaFrodo2688S512Aes,
    akaFrodo5376S512Aes,
    akaFrodo2688S512Shake,
    akaFrodo5376S512Shake]

type
  HandshakeActors = object
    authority: AmeAuthorityKey
    root: AmeAuthorityRoot
    clientKey: AmeIdentityKey
    serverKey: AmeIdentityKey
    clientCert: AmeIdentityCertificate
    serverCert: AmeIdentityCertificate
    auth: AmeAuthentication

proc initActors(tag: string): HandshakeActors {.role: configurator.} =
  ## tag: distinct identity names for one test run.
  result.authority = initAmeAuthorityKey(tag & "-root")
  result.root = initAmeAuthorityRoot(result.authority)
  result.clientKey = initAmeIdentityKey(tag & "-client")
  result.serverKey = initAmeIdentityKey(tag & "-server")
  result.clientCert = issueAmeIdentityCertificate(result.authority,
    result.clientKey, 11'u64, validFrom, validUntil)
  result.serverCert = issueAmeIdentityCertificate(result.authority,
    result.serverKey, 22'u64, validFrom, validUntil)
  result.auth = initAmeCertificateAuthentication(result.root)

proc runFullHandshakeLayout(actors: HandshakeActors, L: AmeSuiteLayout,
    sessionId: uint64) {.role: orchestrator.} =
  ## Complete one AM1A handshake over `L` and exchange sealed frames both ways.
  var
    tier: AmeMaskTier = fullAmeMaskTier(L)
    client: AmeClientHandshake = beginAmeHandshake(sessionId, L, tier)
    server = answerAmeHandshake(client.hello, [initAmeTierPath(L, [tier])],
      actors.auth, actors.serverCert, actors.serverKey)
    clientDone: AmeHandshakeResult = default(AmeHandshakeResult)
    serverDone: AmeHandshakeResult = default(AmeHandshakeResult)
    clientSession: AmeSession = default(AmeSession)
    serverSession: AmeSession = default(AmeSession)
    c2sMsg: ByteSeq = @[byte 1, 2, 3, 4, 5, 6, 7, 8]
    s2cMsg: ByteSeq = @[byte 8, 7, 6, 5, 4, 3, 2, 1]
    frame: ByteSeq = @[]
    opened: Answer[AmePacket] = default(Answer[AmePacket])
  check server.ok
  clientDone = finishAmeHandshake(client, server.value.serverHello,
    actors.auth, actors.clientCert, actors.clientKey, nowUnix)
  check clientDone.ok
  serverDone = acceptAmeHandshake(server.value, clientDone.finish, nowUnix)
  check serverDone.ok
  check clientDone.auth.current.transcriptSalt ==
    serverDone.auth.current.transcriptSalt
  clientSession = initAmeSession(clientDone.auth, peerTrustRequired = false)
  serverSession = initAmeSession(serverDone.auth, peerTrustRequired = false)
  frame = sealAmeFrame(clientSession, acrTcp, c2sMsg)
  opened = openAmeFrame(serverSession, acrTcp, frame)
  check opened.ok and opened.value.payload == c2sMsg
  frame = sealAmeFrame(serverSession, acrTcp, s2cMsg)
  opened = openAmeFrame(clientSession, acrTcp, frame)
  check opened.ok and opened.value.payload == s2cMsg

proc runFullHandshake(actors: HandshakeActors, kems: AmeKemAlgorithms,
    sessionId: uint64) {.role: orchestrator.} =
  ## Complete one AM1A handshake and exchange sealed frames in both directions.
  runFullHandshakeLayout(actors, defaultAmeLayout(kems), sessionId)

proc reassembleThroughDac(A: openArray[uint8], cookie: openArray[uint8],
    secret: AmeCookieSecret, requireCookie: bool): ByteSeq {.role: orchestrator.} =
  ## Shard one framed handshake record into DAC datagrams and feed them back.
  var
    shards: seq[ByteSeq] = ameHandshakeDatagrams(A, cookie)
    inbox: AmeHandshakePackages = default(AmeHandshakePackages)
    fed: AmeHandshakeFeed = default(AmeHandshakeFeed)
    i: int = 0
  check shards.len > 1
  while i < shards.len:
    fed = inbox.feedAmeHandshakeDatagram(shards[i], "127.0.0.1:41000",
      secret, requireCookie = requireCookie)
    check fed.ok
    if fed.done:
      return fed.payload
    i = i + 1
  fail()

suite "AME larger KEM slots (0x10..0x1C)":
  # {.testKind: tkUnit, covers: "encodeAmeSuiteLayout|decodeAmeSuiteLayout".}
  test "wire ids 0x10..0x1C encode and decode cleanly, and 0x1D is refused":
    var
      L1: AmeSuiteLayout = defaultAmeLayout([
        akaNtruHps40961229, akaMlKem2048, akaMlKem4096, akaSaber8,
        akaSaber16, akaFrodo2688Aes, akaFrodo5376Aes, akaFrodo5376S512Aes])
      L2: AmeSuiteLayout = defaultAmeLayout([
        akaX25519, akaFrodo2688Shake, akaFrodo5376Shake,
        akaFrodo2688S512Aes, akaFrodo2688S512Shake, akaFrodo5376S512Shake])
      raw: ByteSeq = encodeAmeSuiteLayout(L1)
      kp512: AmeKeypair = ameKemKeypair(akaFrodo2688S512Aes)
      sealed512: AmeKemCipher = sealAmeKem(akaFrodo2688S512Aes, kp512.publicKey)
    check layoutsEquivalent(decodeAmeSuiteLayout(raw), L1)
    check layoutsEquivalent(decodeAmeSuiteLayout(encodeAmeSuiteLayout(L2)), L2)
    check sealed512.sharedSecret.len == 64
    check openAmeKem(akaFrodo2688S512Aes, sealed512, kp512.secretKey) ==
      sealed512.sharedSecret
    expect ValueError:
      discard decodeAmeKemAlgorithms(@[1'u8, 0x1D'u8])
    expect ValueError:
      discard decodeAmeKemAlgorithms(@[2'u8, 0x1A'u8, 0x19'u8])

  # {.testKind: tkIntegration, covers: "beginAmeHandshake|answerAmeHandshake|finishAmeHandshake|acceptAmeHandshake".}
  test "every 2x and 4x KEM completes a full AM1A handshake and exchanges sealed frames":
    var
      actors: HandshakeActors = initActors("larger-single")
      sid: uint64 = 100'u64
    for a in allLargerKems:
      checkpoint(ameKemName(a))
      runFullHandshake(actors, initAmeAlgorithms([akaX25519, a]), sid)
      sid = sid + 1'u64

  # {.testKind: tkIntegration, covers: "ameHandshakeDatagrams|feedAmeHandshakeDatagram".}
  test "a combined 4x + 512-bit Frodo hybrid handshake shards and reassembles over DAC packages":
    ## All 4x lattice families + Frodo-5376-S512-AES + X25519 (~185 KB hello/reply).
    var
      actors: HandshakeActors = initActors("larger-dac-4x")
      kems: AmeKemAlgorithms = initAmeAlgorithms([
        akaX25519, akaNtruHps40961229, akaMlKem4096, akaSaber16,
        akaFrodo5376S512Aes])
      L: AmeSuiteLayout = defaultAmeLayout(kems)
      tier: AmeMaskTier = fullAmeMaskTier(L)
      sid: uint64 = 777'u64
      secret: AmeCookieSecret = initAmeCookieSecret()
      cookie: ByteSeq = issueAmeCookie(secret,
        "127.0.0.1:41000".toOpenArrayByte(0, 14), int64(epochTime()), sid)
      client: AmeClientHandshake = beginAmeHandshake(sid, L, tier,
        cookie = cookie)
      framedHello: ByteSeq = encodeAmeClientHelloFrame(client.hello,
        retried = true)
      rebuiltHello: ByteSeq = @[]
      decodedHello: AmeClientHello = default(AmeClientHello)
      server: Answer[AmeServerHandshake] = default(Answer[AmeServerHandshake])
      framedReply: ByteSeq = @[]
      rebuiltReply: ByteSeq = @[]
      decodedReply: AmeServerHello = default(AmeServerHello)
      clientDone: AmeHandshakeResult = default(AmeHandshakeResult)
      serverDone: AmeHandshakeResult = default(AmeHandshakeResult)
    check framedHello.len > 180_000
    rebuiltHello = reassembleThroughDac(framedHello, cookie, secret,
      requireCookie = true)
    check rebuiltHello == framedHello
    decodedHello = decodeAmeClientHello(decodeAmeHandshakeFrame(rebuiltHello).record)
    server = answerAmeHandshake(decodedHello, [initAmeTierPath(L, [tier])],
      actors.auth, actors.serverCert, actors.serverKey)
    check server.ok
    framedReply = encodeAmeServerHelloFrame(sid, server.value.serverHello)
    check framedReply.len > 180_000
    rebuiltReply = reassembleThroughDac(framedReply, [], secret,
      requireCookie = false)
    check rebuiltReply == framedReply
    decodedReply = decodeAmeServerHello(L,
      decodeAmeHandshakeFrame(rebuiltReply).record)
    clientDone = finishAmeHandshake(client, decodedReply, actors.auth,
      actors.clientCert, actors.clientKey, nowUnix)
    check clientDone.ok
    serverDone = acceptAmeHandshake(server.value, clientDone.finish, nowUnix)
    check serverDone.ok
    check clientDone.auth.current.transcriptSalt ==
      serverDone.auth.current.transcriptSalt

  # {.testKind: tkIntegration, covers: "hashAmeTier|deriveAmeKey|beginAmeHandshake".}
  test "Frodo-S512 pairs with ahaKeccakXof512 and akfaKeccakXof512 end to end":
    var
      actors: HandshakeActors = initActors("larger-keccak512")
      base: AmeSuiteLayout = defaultAmeLayout([akaX25519, akaFrodo2688S512Aes])
      L: AmeSuiteLayout = initAmeSuiteLayout(
        base.kems, base.ciphers, base.macs,
        initAmeAlgorithms([ahaKeccakXof512]),
        base.signatures,
        initAmeAlgorithms([akfaKeccakXof512]))
      raw: ByteSeq = encodeAmeSuiteLayout(L)
    check layoutsEquivalent(decodeAmeSuiteLayout(raw), L)
    runFullHandshakeLayout(actors, L, 900'u64)
