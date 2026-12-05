## -------------------------------------------------------------------------
## AME Types: signing keys, authority roots, peer trust
## -------------------------------------------------------------------------
##
## One subject of ame/types.nim (which imports and exports every part).

import ../types
import ../transport/types as transport_types
import ../dac/types as dac_types
import protocols/containers/answer
import runePragmas
import ./types_suite
import ./types_exchange
import ./types_frame

type
  AmeIdentitySigningKey* {.role: preparedData.} = object
    algorithm*: AmeSignatureAlgorithm
    publicKey*: ByteSeq

  ## The signing side of an authority. One keypair per occupied slot, in the
  ## same order the public stack lists them, so slot `i` of `signingKeys`
  ## always pairs with slot `i` of `secretKeys`.
  AmeAuthorityRoot* {.role: configurator.} = object
    authority*: string
    signingKeys*: seq[AmeIdentitySigningKey]
      ## The authority's public keys, one per slot. A certificate must carry
      ## one valid proof for every slot listed here -- an authority that signs
      ## with two algorithms cannot be forged by breaking only one of them.

  ## How the two sides proved who they are. The names are the ones the key
  ## schedule drawing uses:
  ##
  ##   am1a   AM1A    an Authority vouches (certificate)
  ##   am1s   AM1S    a known Signature key, pinned in advance
  ##   am1p   AM1P    a Pre-shared key; the hello is also encrypted with it
  ##   am1ps  AM1P+S  both of the above at once: the pre-shared key AND a
  ##                  pinned signature key must check out
  AmeAuthenticationMode* = enum
    am1a = 0, am1s = 1, am1p = 2, am1ps = 3
      ## AM1R describes relay topology, so it is not an authentication mode.

  AmePeerTrustResult* {.role: preparedData.} = object
    ok*: bool
    mode*: AmeAuthenticationMode
    authority*: string
    algorithms*: seq[AmeSignatureAlgorithm]
    subjectKeyId*: string
    serial*: uint64
    err*: string
    peerKeys*: seq[AmeIdentitySigningKey]
      ## Open door only (handshake_authentication.nim): the public keys the
      ## stranger proved it holds.

