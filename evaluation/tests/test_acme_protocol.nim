## -------------------------------------------------------------------------
## otter:vectors  published test keys (RFC 7515, A.3), no secret of ours
## ACME protocol <- the signed envelope, offline (the whole flow: tools/run_acme_pebble_interop.nim)
## -------------------------------------------------------------------------
##
## The judge of the JOSE layer is RFC 7515 appendix A.3: a published ES256
## example (key, signing input and signature) that this code did not make. If
## `verifyEs256` accepts the RFC's signature over the RFC's signing input, the
## spelling (base64url, the dot, SHA-256, r || s) is what every authority reads.

import std/[json, unittest]

import tyr/helpers/bigint
import tyr/signatures/ecdsa_p256
import ../../src/protocols/acme/types
import ../../src/protocols/acme/level0/account_key_ops
import ../../src/protocols/acme/level0/jose_ops
import runePragmas
import protocols/containers/answer

const
  rfcX = "f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU"
  rfcY = "x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0"
  rfcD = "jpsQnnGQmL-YBIffH1136cspYG6-0iY7X1fCE9-E9LI"
  rfcProtected = b64uText("""{"alg":"ES256"}""")
  rfcPayload = b64uText("{\"iss\":\"joe\",\r\n \"exp\":1300819380,\r\n " &
    "\"http://example.com/is_root\":true}")
  rfcSignature = "DtEhU3ljbEg8L38VWAfUAqOyKAM6-Xx-F4GawxaepmXFCgfTjDxw5djxLa8ISlSApmWQxfKTUJqPP3-Kg6NU1Q"

proc rfcKey(): P256AffinePoint {.role: truthBuilder.} =
  ## The public key of the RFC's example.
  result.x = bigFromBytesBe(b64uDecode(rfcX).bytes)
  result.y = bigFromBytesBe(b64uDecode(rfcY).bytes)

suite "base64url":
  # {.testKind: tkUnit, covers: "b64u|b64uText|b64uDecode".}
  test "known encodings, no padding, the url alphabet, and a round trip":
    check b64uText("") == ""
    check b64uText("f") == "Zg"
    check b64uText("fo") == "Zm8"
    check b64uText("foo") == "Zm9v"
    check b64u(@[0xfb'u8, 0xff]) == "-_8"          # + and / would be written for base64
    check b64uDecode("Zm9v") == (true, @[byte 102, 111, 111])
    check b64uDecode("Zg") == (true, @[byte 102])
    check b64uDecode("-_8").bytes == @[0xfb'u8, 0xff]

  # {.testKind: tkEdgeCase, covers: "b64uDecode".}
  test "characters outside the alphabet and impossible lengths are refused":
    check not b64uDecode("Zm9v!").ok
    check not b64uDecode("Zm 9v").ok
    check not b64uDecode("Z").ok                   # one character is never a whole byte
    check not b64uDecode("Zm+v").ok                # + is the other alphabet
    check not b64uDecode("Zm/v").ok
    check not b64uDecode("Zg==").ok                # RFC 7515: no padding

suite "the signed envelope":
  # {.testKind: tkIntegration, covers: "verifyEs256|signingInput".}
  test "RFC 7515 A.3: its signature over its signing input verifies, a changed one does not":
    var
      input: string = rfcProtected & "." & rfcPayload
    check verifyEs256(rfcKey(), input, rfcSignature)
    check not verifyEs256(rfcKey(), input & "x", rfcSignature)
    check not verifyEs256(rfcKey(), input, rfcSignature[0 ..< 85] & "A")
    check not verifyEs256(rfcKey(), input, "")
    check not verifyEs256(rfcKey(), input, rfcSignature & "AA")
    check signingInput("{\"alg\":\"ES256\"}", "") == rfcProtected & "."

  # {.testKind: tkIntegration, covers: "signEs256".}
  test "a signature made here verifies against the RFC's own private key, and is 64 bytes":
    var
      d: P256Scalar = p256ScalarFromBytes(b64uDecode(rfcD).bytes).d
      input: string = rfcProtected & "." & rfcPayload
      s: Answer[string] = signEs256(d, input)
    check bigCmp(p256PublicFromScalar(d).x, rfcKey().x) == 0
    check bigCmp(p256PublicFromScalar(d).y, rfcKey().y) == 0
    check s.ok
    check b64uDecode(s.value).bytes.len == 64
    check verifyEs256(rfcKey(), input, s.value)
    check not signEs256(default(P256Scalar), input).ok

  # {.testKind: tkUnit, covers: "jwsFlattened|jsonString".}
  test "the request body is the flattened JSON form, and says what was signed":
    var
      d: P256Scalar = p256ScalarFromBytes(b64uDecode(rfcD).bytes).d
      protectedJson: string = "{\"alg\":\"ES256\",\"kid\":" & jsonString("https://ca.example/acct/1") &
        ",\"nonce\":\"abc\",\"url\":\"https://ca.example/new-order\"}"
      j: Answer[string] = jwsFlattened(protectedJson, "{\"a\":1}", d)
      doc: JsonNode = nil
    check j.ok
    doc = parseJson(j.value)
    check doc.len == 3
    check b64uDecode(doc["protected"].getStr()).bytes == @(protectedJson.toOpenArrayByte(0, protectedJson.high))
    check verifyEs256(rfcKey(), doc["protected"].getStr() & "." & doc["payload"].getStr(),
      doc["signature"].getStr())
    check jsonString("a\"b\nc") == "\"a\\\"b\\nc\""

suite "the account key as the authority reads it":
  # {.testKind: tkUnit, covers: "jwkP256|jwkThumbprint|keyAuthorization".}
  test "the JWK is spelled in one way, and the thumbprint is the SHA-256 of that text":
    var
      jwk: string = jwkP256(rfcKey())
    check jwk == "{\"crv\":\"P-256\",\"kty\":\"EC\",\"x\":\"" & rfcX & "\",\"y\":\"" & rfcY & "\"}"
    check jwkThumbprint(rfcKey()) == "oKIywvGUpTVTyxMQ3bwIIeQUudfr_CkLMjCE19ECD-U"
    check keyAuthorization("evaGxfADs6pSRb2LAv9IZf17Dt3juxGJ-PCt92wr-oA", rfcKey()) ==
      "evaGxfADs6pSRb2LAv9IZf17Dt3juxGJ-PCt92wr-oA." & "oKIywvGUpTVTyxMQ3bwIIeQUudfr_CkLMjCE19ECD-U"

suite "the account key in its file":
  # {.testKind: tkUnit, covers: "accountKeyFromPem".}
  test "a saved key reads back as the same account":
    var
      k: AcmeAccountKey = newAccountKey()
      r: Answer[AcmeAccountKey] = accountKeyFromPem(accountKeyToPem(k))
    check r.ok
    check r.value.d == k.d and r.value.pub == k.pub

  # {.testKind: tkEdgeCase, covers: "accountKeyFromPem".}
  test "a file that is no key is refused with a reason":
    var
      r: Answer[AcmeAccountKey] = accountKeyFromPem("not a key")
    check not r.ok and r.err.len > 0
    r = accountKeyFromPem("")
    check not r.ok
