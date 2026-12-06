#import "../helpers.typ": *

= Week 2: Security Definitions

#definition("Correctness")[
  $("KeyGen", "Enc", "Dec")$ is correct iff $forall k in K, forall m in M: Pr["Dec"(k, "Enc"(k, m)) = m] = 1$.
]

#idx("One-time pad")*One-time pad (OTP)* over $M = C = K = {0,1}^lambda$: $"Enc"(k, m) = k xor m$, $"Dec"(k, c) = k xor c$. Correct since $k xor k xor m = m$.

== Libraries

#idx("Library (security definition)")*Library:* set of procedures with shared private state. $A compose L$ means adversary $A$ only talks to $L$ through its interface, then outputs a bit.

#definition("Interchangeable libraries")[
  $L_1 equiv L_2$ if for *all* $A$: $Pr[A compose L_1 = 1] = Pr[A compose L_2 = 1]$.
]

*Note:* to show *insecurity*, you only need one $A$ that distinguishes.

== One-Time Secrecy

#idx("One-time secrecy")#libs(
  lib("ots-real")[$"CTXT"(m in M)$: \ #ind $k <- "KeyGen"()$ \ #ind $c <- "Enc"(k, m)$ \ #ind return $c$],
  $equiv$,
  lib("ots-rand")[$"CTXT"(m in M)$: \ #ind $c <- C$ \ #ind return $c$],
)

*Proof (OTP):* for fixed $m, c$ exactly one key gives $c$, namely $k = c xor m$. So $Pr[c] = 1 slash |K| = 1 slash |C|$, same as $L_"ots-rand"$.

#libs(
  lib("ots-L")[$"CTXT"(m_L, m_R in M)$: \ #ind $k <- "KeyGen"()$ \ #ind return $"Enc"(k, m_L)$],
  $equiv$,
  lib("ots-R")[$"CTXT"(m_L, m_R in M)$: \ #ind $k <- "KeyGen"()$ \ #ind return $"Enc"(k, m_R)$],
)

#idx("Real-or-random vs left-or-right")#note[*Note:* real-or-random $=>$ left-or-right, but *not* the other way. *Counterexample:* $"Enc"(k, m) = (k xor m) || 0$ is left-or-right secure, but ciphertexts always end in 0, so they aren't random.]

== Computational Security

$equiv$ is too strong: attacker can always *guess the key*, which works with probability $2^(-lambda)$. #idx("Brute force")*Brute force* over all keys takes $2^lambda$ steps:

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

#idx("Polynomial-time adversary")So we only look at *polynomial-time* attackers and allow *negligible* advantage.

#definition("Negligible")[
  $f : NN -> RR$ is negligible if $lim_(lambda -> oo) p(lambda) f(lambda) = 0$ for every polynomial $p$.
]

#definition("Indistinguishable libraries")[
  $L_1 approx L_2$ if for all polynomial-time $A$, $|Pr[A compose L_1 = 1] - Pr[A compose L_2 = 1]|$ is negligible in $lambda$.
]

#idx("Hybrid proof")#idx("Composition of libraries")*Properties* (used in hybrid proofs): (1) $L_1 equiv L_2 => L_1 approx L_2$; (2) $approx$ is transitive; (3) $L_1 approx L_2 => L compose L_1 approx L compose L_2$ for poly-time $L$.

== PRFs and PRPs

#idx("PRF (pseudorandom function)")*Idea:* stretch a short key into many OTP keys $F(k, 1), F(k, 2), dots$

#libs(
  lib("prf-real", sup: $F$)[$k <- {0,1}^lambda$ \ $"Lookup"(x in {0,1}^"in")$: \ #ind return $F(k, x)$],
  $approx$,
  lib("prf-rand", sup: $F$)[$T :=$ empty array \ $"Lookup"(x in {0,1}^"in")$: \ #ind if $T[x]$ undefined: \ #ind #ind $T[x] <- {0,1}^"out"$ \ #ind return $T[x]$],
)

#idx("PRP (pseudorandom permutation)")#idx("Block cipher")*Problem:* PRFs aren't injective or invertible. *Fix:* a *PRP* (block cipher) $F : {0,1}^lambda times {0,1}^B -> {0,1}^B$ also has an efficient inverse $F^(-1)$. Ideal library samples *without replacement*:

#libs(
  lib("prp-real", sup: $F$)[$k <- {0,1}^lambda$ \ $"Lookup"(x in {0,1}^B)$: \ #ind return $F(k, x)$],
  $approx$,
  lib("prp-rand", sup: $F$)[$T :=$ empty, $S := emptyset$ \ $"Lookup"(x in {0,1}^B)$: \ #ind if $T[x]$ undefined: \ #ind #ind $T[x] <- {0,1}^B without S$ \ #ind #ind $S := S union {T[x]}$ \ #ind return $T[x]$],
)

#attack("deterministic encryption")[$"Enc"(k, m) := F(k, m)$ is not CPA-secure. Same $m$ twice gives same ciphertext, so repeats are visible.]
