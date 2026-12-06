#import "../helpers.typ": *

= Week 7: Key Exchange and RSA

== Why Key Exchange?

- #idx("Key exchange")*Chicken and egg:* need a key for a secure channel, and a secure channel to share the key.
- *Scaling:* $n$ users need $n(n-1) slash 2 = O(n^2)$ keys. One shared key means one compromise breaks everything.

Can't agree on a secret over a public channel unconditionally, so need a hard computational problem (Diffie and Hellman, 1976).

== Defining Key Exchange

#idx("Key exchange")*KE protocol:* one algorithm per message, plus one per party to derive $k$. Correct if both parties get the same $k$.

#libs(
  lib("ke-real")[$(t, k) <- "EXECPROT"(Sigma)$ \ $"TEST"()$: \ #ind return $(t, k)$],
  $approx$,
  lib("ke-rand")[$(t, k) <- "EXECPROT"(Sigma)$ \ $k' <- Sigma"."K$ \ $"TEST"()$: \ #ind return $(t, k')$],
)

#idx("Transcript")#idx("Passive security")$t$ is the transcript. This is *passive (CPA)* security: attacker only listens. CCA version ($L_"ke-cca-real" approx L_"ke-cca-rand"$) also lets it send modified responses to party 1 ($"Query"_"Req"$, $"Query"_"Res"$) and see the resulting keys.

== RSA

#definition("RSA")[
  _Rivest, Shamir and Adleman, 1977._ \
  *KeyGen*: primes $p, q$; $N = p q$; $e$ with $gcd(e, phi(N)) = 1$ where $phi(N) = (p-1)(q-1)$; $d = e^(-1) mod phi(N)$. \
  *Forward*$(m in ZZ_N^(ast.basic))$: $c = m^e mod N$. #h(2em) *Backward*$(c)$: $m = c^d mod N$.
]

#idx("Euler's theorem")*Correctness:* $(m^e)^d = m^(1 + k phi(N)) = m mod N$ by Euler ($x^(phi(N)) = 1$ for $x in ZZ_N^(ast.basic)$).

#idx("Trapdoor one-way function")RSA is a *trapdoor one-way function*: forward easy, backward hard, unless you know the trapdoor $d$.

#idx("RSA assumption")#libs(
  lib("rsa-real")[$N, e, d <- "RSA.KeyGen"()$ \ $Y <- ZZ_N^(ast.basic)$ \ $"Challenge"()$: return $(N, e, Y)$ \ $"Check"(X in ZZ_N^(ast.basic))$: \ #ind return $Y == X^e mod N$],
  $approx$,
  lib("rsa-ideal")[$N, e, d <- "RSA.KeyGen"()$ \ $Y <- ZZ_N^(ast.basic)$ \ $"Challenge"()$: return $(N, e, Y)$ \ $"Check"(X in ZZ_N^(ast.basic))$: \ #ind return false],
)

== Key Exchange from RSA

#idx("RSA key exchange")#protocol(
  "Alice", "Bob",
  [$N, e, d <- "RSA.KeyGen"()$], send($(N, e)$), [$R <- ZZ_N^(ast.basic)$],
  [], recv($c_2 = R^e$), [$k_2 = H(R)$],
  [$k_1 = H(c_2^d)$], [], [],
)

#attack("naive RSA-KE")[If $k = R$ directly (no hash), attacker computes $k^e$ and compares with $c_2$. Real key trivially distinguishable from random.]

#idx("Random oracle model (ROM)")#idx("Programming the random oracle")*Fix:* $k = H(R)$ with $H$ a random oracle. *Proof sketch* (hybrids):
+ Inline the protocol: $(c_1, c_2, k) = ((N, e), R^e, H(R))$.
+ Program oracle so $H(R) := k$ for fresh random $k$. Attacker only notices if it queries $H(R)$.
+ Replace $R^e$ with random $C$; oracle spots the special input by checking $A^e = C$, i.e. $L_"rsa".$Check$(A)$.
+ RSA assumption: Check always returns false, so $k$ is independent of everything, i.e. $L_"ke-rand"$.
