#import "../helpers.typ": *

= Week 6: Hash Functions

#idx("Password storage")*Motivation:* never store passwords in plain text. Store $F("password")$ and compare on login. What should $F$ be?

#definition("Hash function")[
  $H : {0,1}^(ast.basic) -> {0,1}^lambda$, efficient to compute and *compressing*. $m$ is the message, $h = H(m)$ the *digest*.
]

- #idx("Collision resistance")*Collision resistance:* hard to find any $m_1 != m_2$ with $H(m_1) = H(m_2)$.
- #idx("Second-preimage resistance")*Second-preimage resistance:* given $m_1$, hard to find $m_2 != m_1$ with $H(m_1) = H(m_2)$.

== Random Oracles

#idx("Random oracle model (ROM)")Idealised hash. Both adversary _and_ scheme can query it at any time:

#libs(lib("RO")[$"state" := emptyset$ \ $"Hash"(x)$: \ #ind if $(x, y) in "state"$: return $y$ \ #ind $y <- {0,1}^lambda$ \ #ind $"state" := "state" union {(x, y)}$ \ #ind return $y$])

No real function does this (random oracles provably can't exist), but it's a handy model. Oracle is external to the adversary, so proofs can *see and program* its queries. Useful for key exchange and signatures.

== Generic Attacks

#align(center, table(
  columns: 3,
  stroke: 0.5pt + nord4,
  inset: 5pt,
  [*Attack*], [*Method*], [*Work for $lambda$-bit output*],
  [Second preimage], [try random $m_2$ until $H(m_2) = H(m_1)$], [$approx 2^lambda$],
  [#idx("Birthday attack")Collision], [hash random $m_i$, wait for a repeat], [$approx 2^(lambda slash 2)$ (birthday)],
))

*Second preimage:* after $q = c dot 2^lambda$ tries, $Pr["fail"] <= (1 - 2^(-lambda))^q <= e^(-c)$. *Collision:* $"BirthdayProb"(q, 2^lambda) >= 0.632 q(q-1) slash 2^(lambda+1) approx q^2 slash 2^lambda$.

#note[*Note:* 128-bit collision security needs a *256-bit* output.]

== Defining Collision Resistance Properly

Folk definition $L_"hcr-real"$ ($"Test"$ checks $H(m_1) = H(m_2)$) $approx$ $L_"hcr-ideal"$ ($"Test"$ checks $m_1 = m_2$) *can't be achieved*: collisions exist, so attacker code could just have one *hard-coded*. MACs don't have this problem since each attacker gets a fresh key. #idx("Salt")*Fix:* public random *salt*:

#libs(
  lib("hcr-real")[$s <- {0,1}^lambda$ \ $"Getsalt"()$: return $s$ \ $"Test"(m_1, m_2)$: \ #ind return $H(s, m_1) == H(s, m_2)$],
  $approx$,
  lib("hcr-ideal")[$s <- {0,1}^lambda$ \ $"Getsalt"()$: return $s$ \ $"Test"(m_1, m_2)$: \ #ind return $m_1 == m_2$],
)

*In practice:* $H'(s, m) = "SHA-256"(s || m)$.

#attack("password table cracking")[With one global salt, a single dictionary or precomputed table attacks every user at once. Use a *per-user salt* $s_u$, store $(u, s_u, H(s_u, "pw"))$, so each password has to be cracked separately.]

== Merkle–Damgård

#idx("Merkle–Damgård construction")#idx("Compression function")Build $H : {0,1}^(ast.basic) -> {0,1}^lambda$ from compression function $h : {0,1}^(t + lambda) -> {0,1}^lambda$:

#dg(
  spacing: (11mm, 6mm),
  tnode((0, 1), $0^lambda$),
  tnode((1, 0), $m_1$), tnode((2, 0), $m_2$), tnode((3, 0), $dots$), tnode((4, 0), $m_k = |m|$),
  node((1, 1), $h$), node((2, 1), $h$), tnode((3, 1), $dots$), node((4, 1), $h$),
  tnode((5, 1), $H(m)$),
  edge((0, 1), (1, 1), "->"),
  edge((1, 1), (2, 1), $y_1$, "->"),
  edge((2, 1), (3, 1), $y_2$, "->"),
  edge((3, 1), (4, 1), "->"),
  edge((4, 1), (5, 1), "->"),
  edge((1, 0), (1, 1), "->"), edge((2, 0), (2, 1), "->"), edge((4, 0), (4, 1), "->"),
)

#idx("MD padding")*MD padding:* pad $m$ with zeros to a multiple of $t$, then append a block encoding $|m|$. *Example* ($t = 4$): $"MDPad"(001101) = 0011 | 0100 | 0110$.

#theorem[If $h$ is collision-resistant then so is $H^h$.]

*Proof idea:* take a collision $m != m'$ in $H^h$. If $|m| != |m'|$, last blocks differ, so the last $h$ calls collide. If $|m| = |m'|$, walk backwards through the chain: at some point the inputs to $h$ differ but the outputs match, i.e. a collision in $h$.
