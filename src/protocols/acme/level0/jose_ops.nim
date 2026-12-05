## ---------------------------------------------------------------------
## ACME JOSE <- the signed envelope every ACME request travels in (RFC 7515)
## ---------------------------------------------------------------------
##
## A certificate authority does not take a password. Every request to it is a
## small JSON document SIGNED with the account's key:
##
##   {"protected": b64u({"alg":"ES256","kid":"<account url>","nonce":"..","url":".."}),
##    "payload":   b64u(<the request, as JSON>),            "" for a plain read
##    "signature": b64u(r || s)}                            64 bytes, ES256
##
##   b64u = base64 with - and _ and without =  ("base64url")
##   signed bytes = b64u(protected) + "." + b64u(payload)
##
## The account key is a P-256 key; its public half travels once, as a JWK
## (`{"crv":"P-256","kty":"EC","x":..,"y":..}`), in the very first request. A
## token the authority hands out for a domain check is answered with the
## KEY AUTHORIZATION  token + "." + b64u(SHA-256(JWK in that exact spelling)):
## only the holder of the account key can write it.
##
## The signing input is checked against RFC 7515 appendix A.3 (a published
## ES256 example) in evaluation/tests/test_acme_protocol.nim.

import std/[base64, json, strutils]
import tyr/hashes/sha256
import tyr/helpers/bigint
import tyr/signatures/ecdsa_p256
import ../../types
import runePragmas

proc b64u*(A: openArray[byte]): string {.role: dataWriter.} =
  ## A: bytes -> base64url without padding.
  result = encode(A, safe = true)
  result.removeSuffix('=')
  result.removeSuffix('=')

proc b64uText*(s: string): string {.role: dataWriter.} =
  ## s: text -> base64url of its bytes.
  result = b64u(s.toOpenArrayByte(0, s.high))

proc b64uDecode*(s: string): tuple[ok: bool, bytes: ByteSeq] {.role: parser.} =
  ## s: base64url, with or without padding -> its bytes; not ok when a
  ## character is not in the alphabet or the length is impossible.
  var
    t: string = s.replace('-', '+').replace('_', '/')
    d: string = ""
  if s.len mod 4 == 1 or not s.allCharsInSet({'A' .. 'Z', 'a' .. 'z', '0' .. '9', '-', '_'}):
    return (false, @[])
  while t.len mod 4 != 0:
    t.add('=')
  d = decode(t)
  result = (true, @(d.toOpenArrayByte(0, d.high)))

proc jwkP256*(pub: P256AffinePoint): string {.role: dataWriter.} =
  ## pub: the account's public key -> its JWK, members in lexicographic order
  ## and no spaces: the one spelling the thumbprint (and so the key
  ## authorization) is computed from.
  result = "{\"crv\":\"P-256\",\"kty\":\"EC\",\"x\":\"" &
    b64u(bigToBytesBe(pub.x, p256FieldBytes)) & "\",\"y\":\"" &
    b64u(bigToBytesBe(pub.y, p256FieldBytes)) & "\"}"

proc jwkThumbprint*(pub: P256AffinePoint): string {.role: dataWriter.} =
  ## pub -> the JWK thumbprint (RFC 7638): b64u of the SHA-256 of the JWK text.
  var
    j: string = jwkP256(pub)
  result = b64u(sha256Hash(j.toOpenArrayByte(0, j.high)))

proc keyAuthorization*(token: string; pub: P256AffinePoint): string {.
    role: dataWriter.} =
  ## token/pub: a challenge token and the account key -> the text the web
  ## server must answer with at /.well-known/acme-challenge/<token>.
  result = token & "." & jwkThumbprint(pub)

proc signingInput*(protectedJson, payloadJson: string): string {.
    role: dataWriter.} =
  ## protectedJson/payloadJson: the two JSON texts ("" payload = a plain read)
  ## -> the text that is signed: b64u(protected) "." b64u(payload).
  result = b64uText(protectedJson) & "." & b64uText(payloadJson)

proc signEs256*(d: BigInt; input: string): tuple[ok: bool, sig: string,
    err: string] {.role: math.} =
  ## d/input: the account's private scalar and the signing input -> the
  ## signature as b64u of r || s (32 + 32 bytes), as JWS wants it (not DER).
  var
    s: EcdsaSignResult = ecdsaSignP256(d, input.toOpenArrayByte(0, input.high))
  if not s.ok:
    return (false, "", s.err)
  result = (true, b64u(bigToBytesBe(s.signature.r, p256FieldBytes) &
    bigToBytesBe(s.signature.s, p256FieldBytes)), "")

proc verifyEs256*(pub: P256AffinePoint; input, sig: string): bool {.role: math.} =
  ## pub/input/sig: a public key, a signing input and a b64u signature -> true
  ## when it is a good ES256 signature (used by the tests and by anything that
  ## wants to check what it is about to send).
  var
    raw: tuple[ok: bool, bytes: ByteSeq] = b64uDecode(sig)
  if not raw.ok or raw.bytes.len != 64:
    return false
  result = ecdsaVerifyP256(pub, input.toOpenArrayByte(0, input.high),
    EcdsaSignature(r: bigFromBytesBe(raw.bytes[0 ..< 32]),
      s: bigFromBytesBe(raw.bytes[32 ..< 64])))

proc jwsFlattened*(protectedJson, payloadJson: string; d: BigInt): tuple[
    ok: bool, body: string, err: string] {.role: dataWriter.} =
  ## protectedJson/payloadJson/d: the header, the request and the private
  ## scalar -> the request body: the flattened JSON serialization.
  var
    input: string = signingInput(protectedJson, payloadJson)
    sig: tuple[ok: bool, sig: string, err: string] = signEs256(d, input)
  if not sig.ok:
    return (false, "", sig.err)
  result = (true, "{\"protected\":\"" & b64uText(protectedJson) &
    "\",\"payload\":\"" & b64uText(payloadJson) & "\",\"signature\":\"" &
    sig.sig & "\"}", "")

proc jsonString*(s: string): string {.role: dataWriter.} =
  ## s -> a JSON string literal with s escaped (a URL or a nonce from the
  ## authority goes into a header through here, never pasted).
  result = $(%s)
