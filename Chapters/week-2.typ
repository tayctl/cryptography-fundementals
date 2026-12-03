#import "../helpers.typ": *

= Week 2: Security Definitions

#definition("Correctness")[
  $("KeyGen", "Enc", "Dec")$ is correct iff $forall k in K, forall m in M: Pr["Dec"(k, "Enc"(k, m)) = m] = 1$.
]

*One-time pad* over $M = C = K = {0,1}^lambda$: $"Enc"(k, m) = k xor m$ and $"Dec"(k, c) = k xor c$. It is correct since $k xor k xor m = m$.

== Libraries

A *library* $L$ is a set of procedures with shared private state. $A compose L$ means adversary $A$ interacts with $L$ only through its interface and outputs a bit.

#definition("Interchangeable libraries")[
  $L_1 equiv L_2$ if for *all* $A$: $Pr[A compose L_1 = 1] = Pr[A compose L_2 = 1]$.
]

To show *insecurity* you just need one distinguishing $A$.

== One-time secrecy

#libs(
  lib("ots-real")[$"CTXT"(m in M)$: \ #ind $k <- "KeyGen"()$ \ #ind $c <- "Enc"(k, m)$ \ #ind return $c$],
  $equiv$,
  lib("ots-rand")[$"CTXT"(m in M)$: \ #ind $c <- C$ \ #ind return $c$],
)

*OTP proof*: for any fixed $m, c$, exactly one key gives $c$, namely $k = c xor m$. So $Pr[c] = 1 slash |K| = 1 slash |C|$, the same as in $L_"ots-rand"$.

#libs(
  lib("ots-L")[$"CTXT"(m_L, m_R in M)$: \ #ind $k <- "KeyGen"()$ \ #ind return $"Enc"(k, m_L)$],
  $equiv$,
  lib("ots-R")[$"CTXT"(m_L, m_R in M)$: \ #ind $k <- "KeyGen"()$ \ #ind return $"Enc"(k, m_R)$],
)

#note[Real-or-random $=>$ left-or-right, but *not* the converse. *Counterexample*: $"Enc"(k, m) = (k xor m) || 0$ is left-or-right secure, yet its ciphertexts always end in 0, so they aren't random.]

== Computational security

Demanding $equiv$ is too strong: an attacker can always *guess the key*, succeeding with probability $2^(-lambda)$. A *brute-force search* over all keys takes $2^lambda$ steps:

#align(center, table(
  columns: 2,
  stroke: 0.5pt + nord4,
  inset: 5pt,
  [*Duration (in ns)*], [$log_2$],
  [an hour], [42],
  [a year], [54.8],
  [a human life], [61.1],
  [age of the universe], [88.5],
))

So we only consider *polynomial-time* attackers and allow *negligible* advantage.

#definition("Negligible")[
  $f : NN -> RR$ is negligible if $lim_(lambda -> oo) p(lambda) f(lambda) = 0$ for every polynomial $p$.
]

#definition("Indistinguishable libraries")[
  $L_1 approx L_2$ if for all polynomial-time $A$, $|Pr[A compose L_1 = 1] - Pr[A compose L_2 = 1]|$ is negligible in $lambda$.
]

*Properties* (used for hybrid proofs): (1) $L_1 equiv L_2 => L_1 approx L_2$; (2) $approx$ is transitive; (3) if $L_1 approx L_2$ then $L compose L_1 approx L compose L_2$ for polynomial-time $L$.

== PRFs and PRPs

Idea: stretch a short key into many OTP keys $F(k, 1), F(k, 2), dots$

#libs(
  lib("prf-real", sup: $F$)[$k <- {0,1}^lambda$ \ $"Lookup"(x in {0,1}^"in")$: \ #ind return $F(k, x)$],
  $approx$,
  lib("prf-rand", sup: $F$)[$T :=$ empty array \ $"Lookup"(x in {0,1}^"in")$: \ #ind if $T[x]$ undefined: \ #ind #ind $T[x] <- {0,1}^"out"$ \ #ind return $T[x]$],
)

A PRF is neither injective nor invertible. A *PRP* (block cipher) $F : {0,1}^lambda times {0,1}^B -> {0,1}^B$ additionally has an efficient inverse $F^(-1)$, and its ideal library samples *without replacement*:

#libs(
  lib("prp-real", sup: $F$)[$k <- {0,1}^lambda$ \ $"Lookup"(x in {0,1}^B)$: \ #ind return $F(k, x)$],
  $approx$,
  lib("prp-rand", sup: $F$)[$T :=$ empty, $S := emptyset$ \ $"Lookup"(x in {0,1}^B)$: \ #ind if $T[x]$ undefined: \ #ind #ind $T[x] <- {0,1}^B without S$ \ #ind #ind $S := S union {T[x]}$ \ #ind return $T[x]$],
)

#attack("deterministic encryption")[$"Enc"(k, m) := F(k, m)$ is not CPA-secure. Encrypting the same $m$ twice gives the same ciphertext, so repeats are visible.]
