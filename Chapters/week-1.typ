#import "../helpers.typ": *

= Week 1: Introduction and the Security Mindset

== The landscape

#align(center, table(
  columns: 3,
  align: left,
  stroke: 0.5pt + nord4,
  inset: 6pt,
  [], [*Confidentiality*], [*Integrity / authentication*],
  [*Symmetric* (shared $k$)], [Encryption: $"Enc"_k, "Dec"_k$], [MACs],
  [*Public-key* ($p k, s k$)], [PKE: encrypt with $p k$], [Signatures: sign with $s k$],
))

Beyond these: key agreement, secure computation, zero-knowledge proofs, privacy-enhancing tech (e-voting, anonymous credentials) and quantum cryptography.

== Professional paranoia

Assume an adversary exists, is rational, knows the state of the art, can intercept and alter messages, and knows all your algorithms. "Nobody knows our algorithm" or "we couldn't break it ourselves" are *not* security arguments.

#definition("Kerckhoffs' principle")[
  A system must be secure even if the attacker knows everything about it except the key. So security relies only on the secrecy of the key, and on how the key is chosen.
]

== Historical ciphers

#align(center, table(
  columns: 4,
  align: left,
  stroke: 0.5pt + nord4,
  inset: 6pt,
  [*Cipher*], [*Encryption*], [*Keys*], [*Why it breaks*],
  [Caesar], [$c_i = m_i + 3 mod 26$], [none], [algorithm is public],
  [Shift], [$c_i = m_i + k mod 26$], [26], [brute force],
  [Vigenère], [$c_i = m_i + k_(i mod lambda)$], [$26^lambda$], [key repeats; English structure leaks],
  [One-time pad], [$c_i = m_i + k_i$], [$26^(|m|)$], [secure (if key used once)],
))

== Security games

A *symmetric-key encryption scheme* is $("KeyGen", "Enc", "Dec")$ with key space $K$, message space $M$, ciphertext space $C$. KeyGen is randomised, Enc may be, and Dec is deterministic.

The attacker interacts with one of two worlds and must decide which one it's in. Distinguishing is a *weak* goal for the attacker: recovering the key or message would certainly let it distinguish, so ruling out distinguishing rules those out too.

#libs(
  lib("real")[$"Encrypt"(m in M)$: \ #ind $k <- "KeyGen"()$ \ #ind $c <- "Enc"(k, m)$ \ #ind return $c$],
  "vs",
  lib("rand")[$"Encrypt'"(m in M)$: \ #ind $c <- C$ \ #ind return $c$],
)

*IND-CPA game*

#protocol(
  "Challenger", "Adversary",
  [$k <- "KeyGen"()$, $b <- {0,1}$], recv($m_0, m_1$), [],
  [$c <- "Enc"(k, m_b)$], send($c$), [],
  [win if $b' = b$], recv($b'$), [],
)

*IND-CCA game*: the same, but the adversary may also ask for $"Dec"(k, c)$ on any $c != c^(ast.basic)$ (the challenge ciphertext).

#note[In IND, ciphertexts don't have to look random, only to hide _which_ message was encrypted.]

== Why these definitions are realistic

*Chosen/known plaintext*: protocol messages (HTTP) have fixed structure. ENIGMA operators encrypted public weather reports. At the Battle of Midway the US tricked Japan into encrypting a chosen message.

#attack("chosen ciphertext (iMessage)")[Flip bits in a ciphertext and replay it. If the plaintext bits flip predictably and the receiver reports "malformed message", the attacker learns about the plaintext.]
