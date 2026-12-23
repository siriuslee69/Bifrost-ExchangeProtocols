## ---------------------------------------------------------------------
## ACME shapes <- what goes in and what comes out of the certificate client
## ---------------------------------------------------------------------
##
##   AcmeConfig       what to ask and how patiently             (the caller writes it)
##   AcmeAccountKey   the key the CA knows us by                (made once, kept in a file)
##   AcmeHooks        two things only the caller can do:        place / remove the answer
##   AcmeSend         how one request travels                   (real: HTTPS; tests: a fake)
##   AcmeResult       the certificate and its key, or why not, and a log of the steps
##
## Names used by the rest: the CA is the "certificate authority" (Let's Encrypt,
## a Pebble test server); an "order" is one request for one certificate; an
## "authorization" is the CA's question "do you own this name?"; a "challenge" is
## the test it sets for that (here always http-01: a file on port 80).

import ../http/level1/client_response
import ../http/level2/https_client
import tyr/helpers/bigint
import tyr/signatures/ecdsa_p256
import ../http/types
import runePragmas
import protocols/containers/answer

type
  AcmeSend* = proc (meth, url: string; headers: seq[HeaderField];
      body: string): HttpReply {.closure.}
    ## One request to the CA: method, full address, headers, body.

  AcmePlace* = proc (token, keyAuthorization: string): Outcome {.closure.}
    ## Make `keyAuthorization` readable at
    ## http://<name>/.well-known/acme-challenge/<token>. `token` holds only
    ## letters, digits, `-` and `_` (checked), so it may be a file name.

  AcmeRemove* = proc (token: string) {.closure.}
    ## Take the answer away. Called for every token that was placed.

  AcmeHooks* {.role: configurator.} = object
    place*: AcmePlace
    remove*: AcmeRemove

  AcmeConfig* {.role: configurator.} = object
    directoryUrl*: string
      ## The CA's address list, e.g. https://acme-v02.api.letsencrypt.org/directory
    contacts*: seq[string]
      ## "mailto:you@example.org", for notices about expiry and trouble.
    agreeTerms*: bool
      ## true = we accept the CA's terms of service. Without it most CAs refuse.
    pollMs*: int
      ## How long to wait between two looks at an unfinished order (default 2000).
    maxPolls*: int
      ## How many looks before giving up (default 60).

  AcmeAccountKey* {.role: truthState, expectedCount: [0, 16],
    lifeCycle: lcSession.} = object
    d*: BigInt
    pub*: P256AffinePoint

  AcmeResult* {.role: truthState.} = object
    ok*: bool
    chainPem*: string
      ## Our certificate first, then the ones above it: what a web server loads.
    keyPem*: string
      ## The NEW private key of that certificate (SEC 1, `EC PRIVATE KEY`).
    log*: seq[string]
      ## One line per step that happened, for the caller's log.
    err*: string

proc defaultAcmeConfig*(directoryUrl: string; contacts: seq[string] = @[]): AcmeConfig {.
    role: configurator.} =
  ## directoryUrl/contacts -> a config with the patient defaults.
  result = AcmeConfig(directoryUrl: directoryUrl, contacts: contacts,
    agreeTerms: false, pollMs: 2000, maxPolls: 60)
