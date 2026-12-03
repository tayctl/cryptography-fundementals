#import "../helpers.typ": *

= Week 8: Discrete Logs, Diffie–Hellman and ElGamal

== Discrete logarithms

Given $g$ and $h = g^a mod p$, find $a$. Example with $p = 17$ and $g = 3$:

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

*Hard only if* $p$ is large ($log_2 p approx 15000$ until 2030) *and* $p - 1$ has a large prime factor.

#attack("small exponents")[If $a$ is drawn from a small range it can be brute-forced. This has caused real certificate compromises.]

== Diffie–Hellman key exchange

Public parameters: primes $p, q$ with $q | p - 1$, and $g in ZZ_p^(ast.basic)$ of order $q$.

#protocol(
  "Alice", "Bob",
  [$a <- ZZ_q$], send($A = g^a$), [],
  [], recv($B = g^b$), [$b <- ZZ_q$],
  [$k = B^a = g^(a b)$], [], [$k = A^b = g^(a b)$],
)

The two messages can be sent in either order, or simultaneously. Example: $p = 23, g = 5, a = 4, b = 7$ gives $A = 4, B = 17$ and $k = 17^4 = 4^7 = 8$.

== DH assumptions

#libs(
  lib("ddh-real")[$a, b <- ZZ_q$ \ $"GetInstance"()$: \ #ind return $g, g^a, g^b, g^(a b)$],
  $approx$,
  lib("ddh-ideal")[$a, b, c <- ZZ_q$ \ $"GetInstance"()$: \ #ind return $g, g^a, g^b, g^c$],
)

#libs(
  lib("cdh-real")[$a, b <- ZZ_q$ \ $"GetInstance"()$: return $g, g^a, g^b$ \ $"Test"(h)$: \ #ind return $h == g^(a b) mod p$],
  $approx$,
  lib("cdh-ideal")[$a, b <- ZZ_q$ \ $"GetInstance"()$: return $g, g^a, g^b$ \ $"Test"(h)$: \ #ind return false],
)

Passive security of DH is exactly DDH. The assumptions are related by:
$ "DDH hard" => "CDH hard" => "DLOG hard" $
Proof by contrapositive reductions:
- *DLOG solver $->$ CDH*: get $a$ from $A$, then output $B^a = g^(a b)$.
- *CDH solver $->$ DDH*: compute $g^(a b)$ and compare it with the fourth element.

== Public-key encryption

$"KeyGen"() -> (p k, s k)$, $"Enc"(p k, m)$, $"Dec"(s k, c)$. Crucially, *the adversary can encrypt by itself*.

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

#note[*Group refresher.* Lagrange: the order of $g in ZZ_p^(ast.basic)$ divides $p - 1$. For a safe prime $p = 2q + 1$, any $g in.not {1, p-1}$ with $g^q != 1$ is a generator.]
