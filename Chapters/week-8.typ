#import "../helpers.typ": *

= Week 8: Discrete Logs, Diffie–Hellman and ElGamal

== Discrete Logarithms

#idx("Discrete logarithm (DLOG)")Given $g$ and $h = g^a mod p$, find $a$. *Example* ($p = 17$, $g = 3$):

#align(center, table(
  columns: 10,
  stroke: 0.5pt + nord4,
  inset: 4pt,
  $a$, [1], [2], [3], [4], [5], [6], [7], [8], [9],
  $3^a mod 17$, [3], [9], [10], [13], [5], [15], [11], [16], [*14*],
))

#libs(
  lib("dlog-real")[$g <- ZZ_p^(ast.basic)$, $h <- chevron.l g chevron.r$ \ $"GetParam"()$: return $g, h$ \ $"Test"(a)$: \ #ind return $g^a == h mod p$],
  $approx$,
  lib("dlog-ideal")[$g <- ZZ_p^(ast.basic)$, $h <- chevron.l g chevron.r$ \ $"GetParam"()$: return $g, h$ \ $"Test"(a)$: \ #ind return false],
)

*Only hard if* $p$ is large ($log_2 p approx 15000$ until 2030) *and* $p - 1$ has a large prime factor.

#attack("small exponents")[If $a$ comes from a small range, just brute force it. Has caused real certificate compromises.]

== Diffie–Hellman Key Exchange

#idx("Diffie–Hellman key exchange")Public: primes $p, q$ with $q | p - 1$, and $g in ZZ_p^(ast.basic)$ of order $q$.

#protocol(
  "Alice", "Bob",
  [$a <- ZZ_q$], send($A = g^a$), [],
  [], recv($B = g^b$), [$b <- ZZ_q$],
  [$k = B^a = g^(a b)$], [], [$k = A^b = g^(a b)$],
)

Messages can be sent in any order (or at the same time). *Example:* $p = 23, g = 5, a = 4, b = 7$ gives $A = 4, B = 17$, $k = 17^4 = 4^7 = 8$.

== DH Assumptions

#idx("DDH (decisional Diffie–Hellman)")#libs(
  lib("ddh-real")[$a, b <- ZZ_q$ \ $"GetInstance"()$: \ #ind return $g, g^a, g^b, g^(a b)$],
  $approx$,
  lib("ddh-ideal")[$a, b, c <- ZZ_q$ \ $"GetInstance"()$: \ #ind return $g, g^a, g^b, g^c$],
)

#idx("CDH (computational Diffie–Hellman)")#libs(
  lib("cdh-real")[$a, b <- ZZ_q$ \ $"GetInstance"()$: return $g, g^a, g^b$ \ $"Test"(h)$: \ #ind return $h == g^(a b) mod p$],
  $approx$,
  lib("cdh-ideal")[$a, b <- ZZ_q$ \ $"GetInstance"()$: return $g, g^a, g^b$ \ $"Test"(h)$: \ #ind return false],
)

Passive security of DH is exactly DDH. Relation:
$ "DDH hard" => "CDH hard" => "DLOG hard" $
#idx("Reduction")Proof by reduction (contrapositive):
- *DLOG solver $->$ CDH:* get $a$ from $A$, output $B^a = g^(a b)$.
- *CDH solver $->$ DDH:* compute $g^(a b)$, compare with the fourth element.

== Public-Key Encryption

#idx("Public-key encryption (PKE)")$"KeyGen"() -> (p k, s k)$, $"Enc"(p k, m)$, $"Dec"(s k, c)$. *Note:* the adversary can encrypt by itself.

#libs(
  lib("cpa-L", sup: $Sigma$)[$(p k, s k) <- Sigma".""KeyGen"()$ \ $"Getkey"()$: return $p k$ \ $"CTXT"(m_L, m_R)$: \ #ind return $Sigma".""Enc"(p k, m_L)$],
  $approx$,
  lib("cpa-R", sup: $Sigma$)[$(p k, s k) <- Sigma".""KeyGen"()$ \ $"Getkey"()$: return $p k$ \ $"CTXT"(m_L, m_R)$: \ #ind return $Sigma".""Enc"(p k, m_R)$],
)

#definition("ElGamal")[
  $g$ generates a subgroup of prime order $q$ in $ZZ_p^(ast.basic)$ (where $|ZZ_p^(ast.basic)| = 2q$). \
  *KeyGen*: $s k = a <- ZZ_q$, $p k = g^a$. \
  *Enc*$(p k, m in {0,1})$: $r <- ZZ_q$, $c = (g^r, p k^r dot g^m)$. \
  *Dec*$(a, (c_0, c_1))$: $h = c_1 dot c_0^(-a)$; output 0 if $h = 1$, else 1.
]

#idx("Lagrange's theorem")#idx("Safe prime")#idx("Generator")#note[*Group refresher:* Lagrange says the order of $g in ZZ_p^(ast.basic)$ divides $p - 1$. For a safe prime $p = 2q + 1$, any $g in.not {1, p-1}$ with $g^q != 1$ is a generator.]
