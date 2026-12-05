## ---------------------------------------------------------------------
## ACME <- get a certificate from Let's Encrypt (or any RFC 8555 CA) with no certbot
## ---------------------------------------------------------------------
##
##   import protocols/acme
##
##   var cfg = defaultAcmeConfig("https://acme-staging-v02.api.letsencrypt.org/directory",
##     @["mailto:you@example.org"])
##   cfg.agreeTerms = true
##   var got = obtainCertificate(cfg, newAccountKey(), @["example.org"],
##     AcmeHooks(place: myPlace, remove: myRemove), httpsSender(roots))
##   if got.ok: save got.chainPem and got.keyPem
##
## Only the http-01 challenge (a file on port 80); no wildcard names. The caller
## serves the answer (`place`/`remove`) and saves the two texts; nothing here
## touches a disk, a daemon or a clock but the one `sleep` between two looks.
##
## Layout:
##   types.nim                  <- config, key, hooks, result
##   level0/jose_ops.nim        <- base64url, JWK, thumbprint, the ES256 envelope
##   level0/account_key_ops.nim <- make / save / load the account key
##   level0/reply_ops.nim       <- the CA's JSON into safe values
##   level1/sender_ops.nim      <- the real transport (HTTPS)
##   level1/session_ops.nim     <- directory, nonce, signed POST, account
##   level2/order_ops.nim       <- the whole order

import ./acme/types
import ./acme/level0/[account_key_ops, jose_ops, reply_ops]
import ./acme/level1/[sender_ops, session_ops]
import ./acme/level2/order_ops

export types, account_key_ops, sender_ops, order_ops
export jose_ops.keyAuthorization, jose_ops.jwkThumbprint
export reply_ops.AcmeChallenge, reply_ops.isChallengeToken
