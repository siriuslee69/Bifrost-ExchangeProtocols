## -------------------------------------------------------------------------
## AME Handshake Wire <- the four handshake records, byte for byte
## -------------------------------------------------------------------------
##
## Each record begins with three letters and one version byte, so the first
## four bytes read as a name:
##
##   "AMC2"  client hello        "AMS2"  server hello
##   "AMR2"  hello retry         "AMF2"  client finish
##
## Fixed-size fields carry no length. The nonce is always 32 bytes, so
## writing "32" in front of it every time would say nothing. Variable fields
## carry a length in front, u16 where the field is small by construction and
## u32 only where a post-quantum key can genuinely run to megabytes.
##
## Client hello (AMC2)
##   +---+---+---+---+----------------+------+-----------------------------+
##   | A | M | C | 2 |   session id   | mode |   nonce (32 bytes, fixed)   |
##   +---+---+---+---+----------------+------+-----------------------------+
##     0   1   2   3    4..11           12      13..44
##
##   +--------+---------+--------+--------+--------+---------+
##   | u16 len| layout  | u16 len|  tier  | u16 len| cookie  |  then ...
##   +--------+---------+--------+--------+--------+---------+
##
##   ... in AM1A / AM1S:       u32 len | offer (KEM public keys, clear)
##
##   ... in AM1P / AM1P+S:     the offer is SEALED under the shared secret
##   +------+-------------+-------------+---------+----------------------+
##   | flag | salt (32)   | tag (32)    | u32 len | sealed offer         |
##   +------+-------------+-------------+---------+----------------------+
##     flag: 0 = psk only, 1 = psk + the session key the last session handed out
##
## Byte 12 (right after the session id) is the mode: 0 AM1A, 1 AM1S,
## 2 AM1P, 3 AM1P+S. Which of the two tails follows is decided by it alone.
##
## Hello retry (AMR2)
##   "AMR" | ver | session id u64 | u16 len | cookie
##
## Server hello (AMS2)
##   "AMS" | ver | mode u8 | nonce (32) | u32 len | KEM reply
##         | tagLen u8 | padding u8 | tag (tagLen bytes) | u32 len | sealed
##
## Client finish (AMF2)
##   "AMF" | ver | tagLen u8 | padding u8 | tag | u32 len | sealed block
##
## The two bytes after the KEM reply are the epoch's tunables: how long every
## tag will be, and whether payloads get padded to whole blocks. The responder
## chooses them and the client either adopts them or gives up. They travel in
## the clear because the client needs them to open the block that follows, and
## they are bound into that block's tag, so editing one in flight only breaks
## the handshake.
##
## The sealed block in the last two is ciphertext. It holds the certificate
## and the proofs; nothing outside it says who either side is.

from ../../types import ByteSeq
import ../types
import ./handshake_records
import ../level1/exchange_paths
import ../level1/exchange_wire
import ../level1/suites
import ../level1/padding
import ../../byte_codec
import runePragmas

const
  ameHandshakeWireVersion = 2'u8
    ## 2: modes renamed and AM1P+S added, the pre-shared hello sealed.
  ameHelloSealFieldLen = 32
    ## Salt and tag of a sealed hello, both fixed at 32 bytes.
  ameClientHelloMagic = [uint8('A'), uint8('M'), uint8('C')]
  ameHelloRetryMagic = [uint8('A'), uint8('M'), uint8('R')]
  ameServerHelloMagic = [uint8('A'), uint8('M'), uint8('S')]
  ameClientFinishMagic = [uint8('A'), uint8('M'), uint8('F')]
  ameHandshakeSmallMax = 65_535'u32
  ameHandshakeFieldMax = 16_777_216'u32
  ameCookieMax = 255'u32

proc requireHandshakeHeader(A: openArray[uint8], magic: array[3, uint8],
    r: var WireReader) {.role: parser,
    tag: "codecBoundary|parsing|validation".} =
  ## A/magic/r: validate one top-level handshake record header; r moves past it.
  if A.len < 4 or A[0 .. 2] != magic:
    raise newException(ValueError, "AME handshake wire identity mismatch")
  if A[3] != ameHandshakeWireVersion:
    raise newException(ValueError, "AME handshake wire version mismatch")
  r.pos = 4

proc appendRecordHeader(A: var ByteSeq, magic: array[3, uint8]) {.
    role: dataWriter, tag: "codecBoundary|write".} =
  ## A/magic: three letters and one version byte.
  appendBytes(A, magic)
  A.add(ameHandshakeWireVersion)

proc encodeAmeClientHello*(h: AmeClientHello): ByteSeq {.role: dataWriter,
    tag: "appApi|codecBoundary|write".} =
  ## h: client hello and exact AME KEM offer. Carries no identity.
  if h.sessionId == 0'u64 or h.nonce.len != ameHandshakeNonceLen:
    raise newException(ValueError, "AME client hello is incomplete")
  if uint64(h.cookie.len) > uint64(ameCookieMax):
    raise newException(ValueError, "AME client hello cookie is too large")
  appendRecordHeader(result, ameClientHelloMagic)
  appendU64Le(result, h.sessionId)
  result.add(uint8(ord(h.mode)))
  appendBytes(result, h.nonce)
  appendSmall(result, encodeAmeSuiteLayout(h.layout), ameHandshakeSmallMax, "AME handshake field")
  appendSmall(result, encodeAmeMaskTier(h.initialTier), ameHandshakeSmallMax, "AME handshake field")
  appendSmall(result, h.cookie, ameHandshakeSmallMax, "AME handshake field")
  if not ameModeUsesPsk(h.mode):
    appendLarge(result, encodeAmeExchangeOffer(h.offer), ameHandshakeFieldMax, "AME handshake field")
    return
  if h.offerSalt.len != ameHelloSealFieldLen or
      h.offerTag.len != ameHelloSealFieldLen or h.sealedOffer.len == 0:
    raise newException(ValueError, "AME pre-shared hello is not sealed")
  result.add(if h.usesSessionKey: 1'u8 else: 0'u8)
  appendBytes(result, h.offerSalt)
  appendBytes(result, h.offerTag)
  appendLarge(result, h.sealedOffer, ameHandshakeFieldMax, "AME handshake field")

proc readSealedHelloTail(A: openArray[uint8], r: var WireReader,
    h: var AmeClientHello) {.role: parser, inline,
    tag: "codecBoundary|parsing".} =
  ## A/r/h: the pre-shared tail -- flag, salt, tag, sealed offer. The
  ## offer itself stays unread until the responder opens it.
  var
    flag: uint8 = r.takeU8(A)
  if flag > 1'u8:
    raise newException(ValueError, "AME hello next-secret flag is invalid")
  h.usesSessionKey = flag == 1'u8
  h.offerSalt = r.takeFixed(A, ameHelloSealFieldLen)
  h.offerTag = r.takeFixed(A, ameHelloSealFieldLen)
  h.sealedOffer = r.takeLarge(A, ameHandshakeFieldMax)
  if h.sealedOffer.len == 0:
    raise newException(ValueError, "AME hello sealed offer is empty")

proc decodeAmeClientHello*(A: openArray[uint8]): AmeClientHello {.
    role: parser, tag: "appApi|codecBoundary|parsing".} =
  ## A: complete bounded AMC2 client hello bytes. In the pre-shared modes the
  ## returned hello still holds its offer sealed; `answerAmeHandshake` opens
  ## it with the shared secret.
  var
    B: ByteSeq = @[]
    r: WireReader = wireReader("AME handshake")
    modeByte: uint8 = 0'u8
  requireHandshakeHeader(A, ameClientHelloMagic, r)
  result.sessionId = r.takeU64(A)
  modeByte = r.takeU8(A)
  if modeByte > uint8(ord(high(AmeTrustMode))):
    raise newException(ValueError, "AME authentication mode is invalid")
  result.mode = AmeTrustMode(modeByte)
  if not ameModeBuilt(result.mode):
    raise newException(ValueError, ameModeBuiltError(result.mode))
  result.nonce = r.takeFixed(A, ameHandshakeNonceLen)
  B = r.takeSmall(A, ameHandshakeSmallMax)
  result.layout = decodeAmeSuiteLayout(B)
  B = r.takeSmall(A, ameHandshakeSmallMax)
  result.initialTier = decodeAmeMaskTier(result.layout, B)
  result.cookie = r.takeSmall(A, ameCookieMax)
  if ameModeUsesPsk(result.mode):
    readSealedHelloTail(A, r, result)
  else:
    B = r.takeLarge(A, ameHandshakeFieldMax)
    result.offer = decodeAmeExchangeOffer(result.layout.kems, 0'u8, B)
  if not r.atEnd(A) or result.sessionId == 0'u64:
    raise newException(ValueError, "AME client hello wire value is invalid")

proc encodeAmeHelloRetry*(r: AmeHelloRetry): ByteSeq {.role: dataWriter,
    tag: "appApi|codecBoundary|write".} =
  ## r: the server's request that the client prove its return address.
  if r.sessionId == 0'u64 or r.cookie.len == 0 or
      uint64(r.cookie.len) > uint64(ameCookieMax):
    raise newException(ValueError, "AME hello retry is incomplete")
  appendRecordHeader(result, ameHelloRetryMagic)
  appendU64Le(result, r.sessionId)
  appendSmall(result, r.cookie, ameHandshakeSmallMax, "AME handshake field")

proc decodeAmeHelloRetry*(A: openArray[uint8]): AmeHelloRetry {.role: parser,
    tag: "appApi|codecBoundary|parsing".} =
  ## A: complete bounded AMR2 hello retry bytes.
  var
    r: WireReader = wireReader("AME handshake")
  requireHandshakeHeader(A, ameHelloRetryMagic, r)
  result.sessionId = r.takeU64(A)
  result.cookie = r.takeSmall(A, ameCookieMax)
  if not r.atEnd(A) or result.sessionId == 0'u64 or result.cookie.len == 0:
    raise newException(ValueError, "AME hello retry wire value is invalid")

proc encodeAmeServerHello*(h: AmeServerHello): ByteSeq {.role: dataWriter,
    tag: "appApi|codecBoundary|write".} =
  ## h: server nonce and KEM answer in the clear, identity sealed after them.
  if h.nonce.len != ameHandshakeNonceLen or
      h.authTag.len != int(ord(h.params.authTagLen)) or h.sealed.len == 0:
    raise newException(ValueError, "AME server hello is incomplete")
  appendRecordHeader(result, ameServerHelloMagic)
  result.add(uint8(ord(h.mode)))
  appendBytes(result, h.nonce)
  appendLarge(result, encodeAmeExchangeReply(h.reply), ameHandshakeFieldMax, "AME handshake field")
  result.add(uint8(ord(h.params.authTagLen)))
  result.add(uint8(ord(h.params.padding)))
  appendBytes(result, h.authTag)
  appendLarge(result, h.sealed, ameHandshakeFieldMax, "AME handshake field")

proc decodeAmeServerHello*(L: AmeSuiteLayout,
    A: openArray[uint8]): AmeServerHello {.
    role: parser, tag: "appApi|codecBoundary|parsing".} =
  ## L/A: negotiated layout and complete bounded AMS2 server hello bytes.
  var
    B: ByteSeq = @[]
    r: WireReader = wireReader("AME handshake")
  requireHandshakeHeader(A, ameServerHelloMagic, r)
  var modeByte: uint8 = r.takeU8(A)
  if modeByte > uint8(ord(high(AmeTrustMode))):
    raise newException(ValueError, "AME authentication mode is invalid")
  result.mode = AmeTrustMode(modeByte)
  if not ameModeBuilt(result.mode):
    raise newException(ValueError, ameModeBuiltError(result.mode))
  result.nonce = r.takeFixed(A, ameHandshakeNonceLen)
  B = r.takeLarge(A, ameHandshakeFieldMax)
  result.reply = decodeAmeExchangeReply(L.kems, 0'u8, B)
  result.params.authTagLen = ameAuthTagLenFromId(r.takeU8(A))
  result.params.padding = amePaddingPolicyFromId(r.takeU8(A))
  result.authTag = r.takeFixed(A, int(ord(result.params.authTagLen)))
  result.sealed = r.takeLarge(A, ameHandshakeFieldMax)
  if not r.atEnd(A) or result.sealed.len == 0:
    raise newException(ValueError, "AME server hello wire value is invalid")

proc encodeAmeClientFinish*(f: AmeClientFinish): ByteSeq {.
    role: dataWriter, tag: "appApi|codecBoundary|write".} =
  ## f: the client's sealed identity and transcript confirmation.
  if f.authTag.len != int(ord(f.params.authTagLen)) or f.sealed.len == 0:
    raise newException(ValueError, "AME client finish is incomplete")
  appendRecordHeader(result, ameClientFinishMagic)
  result.add(uint8(ord(f.params.authTagLen)))
  result.add(uint8(ord(f.params.padding)))
  appendBytes(result, f.authTag)
  appendLarge(result, f.sealed, ameHandshakeFieldMax, "AME handshake field")

proc decodeAmeClientFinish*(A: openArray[uint8]): AmeClientFinish {.
    role: parser, tag: "appApi|codecBoundary|parsing".} =
  ## A: complete bounded AMF2 client finish bytes.
  var
    r: WireReader = wireReader("AME handshake")
  requireHandshakeHeader(A, ameClientFinishMagic, r)
  result.params.authTagLen = ameAuthTagLenFromId(r.takeU8(A))
  result.params.padding = amePaddingPolicyFromId(r.takeU8(A))
  result.authTag = r.takeFixed(A, int(ord(result.params.authTagLen)))
  result.sealed = r.takeLarge(A, ameHandshakeFieldMax)
  if not r.atEnd(A) or result.sealed.len == 0:
    raise newException(ValueError, "AME client finish wire value is invalid")
