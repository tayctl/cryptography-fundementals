#import "../helpers.typ": *

= Week 1: Introduction and the Security Mindset

== Overview

#align(center, table(
  columns: 3,
  align: left,
  stroke: 0.5pt + nord4,
  inset: 6pt,
  [], [*Confidentiality*], [*Integrity / authentication*],
  [#idx("Symmetric-key cryptography")*Symmetric* (shared $k$)], [Encryption: $"Enc"_k, "Dec"_k$], [MACs],
  [*Public-key* ($p k, s k$)], [PKE: encrypt with $p k$], [Signatures: sign with $s k$],
))

Also: key agreement, secure computation, zero-knowledge proofs, privacy-enhancing tech (e-voting, anonymous credentials) and quantum crypto.

== Professional Paranoia

#idx("Professional paranoia")Assume the worst: there is an adversary, it is rational, knows the state of the art, can intercept and alter messages, and knows all your algorithms. "Nobody knows our algorithm" or "we couldn't break it" are *not* security arguments.

#definition("Kerckhoffs' principle")[
  System must be secure even if attacker knows everything except the key. Security only relies on the secrecy of the key (and how it is chosen).
]

== Historical Ciphers

#align(center, table(
  columns: 4,
  align: left,
  stroke: 0.5pt + nord4,
  inset: 6pt,
  [*Cipher*], [*Encryption*], [*Keys*], [*Why it breaks*],
  [#idx("Caesar cipher")Caesar], [$c_i = m_i + 3 mod 26$], [none], [algorithm is public],
  [Shift], [$c_i = m_i + k mod 26$], [26], [brute force],
  [#idx("Vigenère cipher")Vigenère], [$c_i = m_i + k_(i mod lambda)$], [$26^lambda$], [key repeats; English structure leaks],
  [#idx("One-time pad")One-time pad], [$c_i = m_i + k_i$], [$26^(|m|)$], [secure (if key used once)],
))

== Security Games

#idx("SKE (symmetric-key encryption)")*Symmetric-key encryption (SKE):* algorithms $("KeyGen", "Enc", "Dec")$ with key space $K$, message space $M$, ciphertext space $C$. KeyGen is randomised, Enc can be, Dec is deterministic.

*Idea:* attacker talks to one of two worlds and has to guess which. Distinguishing is a *weak* goal: recovering the key or message would let you distinguish, so ruling out distinguishing rules those out too.

#libs(
  lib("real")[$"Encrypt"(m in M)$: \ #ind $k <- "KeyGen"()$ \ #ind $c <- "Enc"(k, m)$ \ #ind return $c$],
  "vs",
  lib("rand")[$"Encrypt'"(m in M)$: \ #ind $c <- C$ \ #ind return $c$],
)

#idx("IND-CPA")*IND-CPA game*

#protocol(
  "Challenger", "Adversary",
  [$k <- "KeyGen"()$, $b <- {0,1}$], recv($m_0, m_1$), [],
  [$c <- "Enc"(k, m_b)$], send($c$), [],
  [win if $b' = b$], recv($b'$), [],
)

#idx("IND-CCA")*IND-CCA game:* same, but adversary can also ask for $"Dec"(k, c)$ on any $c != c^(ast.basic)$ (the challenge ciphertext).

#note[*Note:* in IND, ciphertexts don't need to look random, they just can't reveal _which_ message was encrypted.]

== Are These Definitions Realistic?

#idx("Chosen-plaintext attack")*Chosen/known plaintext:* protocol messages (HTTP) have fixed structure, ENIGMA encrypted public weather reports, and at Midway the US tricked Japan into encrypting a chosen message.

#attack("chosen ciphertext (iMessage)")[Flip bits in a ciphertext and replay it. If plaintext bits flip predictably and receiver complains "malformed message", attacker learns about the plaintext.]
