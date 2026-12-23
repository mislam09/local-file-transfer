#pragma once

#include <string>

#include "crypto/primitives.h"
#include "proto/messages.h"

namespace lft {

// Six-digit comparison code for a first contact, bound to the handshake transcript.
//
// The client commits to its nonce before it sees the server's, and reveals it afterwards. A machine
// in the middle has two different transcripts and must fix its own nonces before it learns the
// honest ones, so it cannot search for values that make both sides show the same code. It gets one
// guess per attempt, with a chance of one in a million.
PairingNonce make_pairing_nonce();
Digest commit_to_nonce(const Digest& transcript, const PairingNonce& client_nonce);
std::string pairing_code(const Digest& transcript, const PairingNonce& client_nonce,
                         const PairingNonce& server_nonce);

}  // namespace lft
