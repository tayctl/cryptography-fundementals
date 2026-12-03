#import "../helpers.typ": *

= Week 7: Key Exchange and RSA

== Why key exchange?

- *Chicken and egg*: you need a key for a secure channel, and a secure channel to share the key.
- *Scaling*: $n$ users need $n(n-1) slash 2 = O(n^2)$ keys. A single shared key means one compromise breaks everything.

Agreeing on a secret over a public channel is impossible unconditionally, so it needs a hard computational problem (Diffie and Hellman, 1976).

== Defining key exchange

A KE protocol has one algorithm per message plus one for each party to derive $k$. It is correct if both parties get the same $k$.

#libs(
  lib("ke-real")[$(t, k) <- "EXECPROT"(Sigma)$ \ $"TEST"()$: \ #ind return $(t, k)$],
  $approx$,
  lib("ke-rand")[$(t, k) <- "EXECPROT"(Sigma)$ \ $k' <- Sigma"."K$ \ $"TEST"()$: \ #ind return $(t, k')$],
)

Here $t$ is the transcript. This is *passive (CPA)* security: the attacker only listens. The CCA version ($L_"ke-cca-real" approx L_"ke-cca-rand"$) also lets it send modified responses to party 1 via $"Query"_"Req"$ and $"Query"_"Res"$ and see the keys that result.

== RSA

#definition("RSA")[
  _Rivest, Shamir and Adleman, 1977._ \
  *KeyGen*: primes $p, q$; $N = p q$; $e$ with $gcd(e, phi(N)) = 1$ where $phi(N) = (p-1)(q-1)$; $d = e^(-1) mod phi(N)$. \
  *Forward*$(m in ZZ_N^(ast.basic))$: $c = m^e mod N$. #h(2em) *Backward*$(c)$: $m = c^d mod N$.
]

*Correctness*: $(m^e)^d = m^(1 + k phi(N)) = m mod N$ by Euler's theorem ($x^(phi(N)) = 1$ for $x in ZZ_N^(ast.basic)$).

RSA is a *trapdoor one-way function*: forward is easy, backward is hard, unless you know the trapdoor $d$.

#libs(
  lib("rsa-real")[$N, e, d <- "RSA.KeyGen"()$ \ $Y <- ZZ_N^(ast.basic)$ \ $"Challenge"()$: return $(N, e, Y)$ \ $"Check"(X in ZZ_N^(ast.basic))$: \ #ind return $Y == X^e mod N$],
  $approx$,
  lib("rsa-ideal")[$N, e, d <- "RSA.KeyGen"()$ \ $Y <- ZZ_N^(ast.basic)$ \ $"Challenge"()$: return $(N, e, Y)$ \ $"Check"(X in ZZ_N^(ast.basic))$: \ #ind return false],
)

== Key exchange from RSA

#protocol(
  "Alice", "Bob",
  [$N, e, d <- "RSA.KeyGen"()$], send($(N, e)$), [$R <- ZZ_N^(ast.basic)$],
  [], recv($c_2 = R^e$), [$k_2 = H(R)$],
  [$k_1 = H(c_2^d)$], [], [],
)

#attack("naive RSA-KE")[If $k = R$ is used directly (no hash), the attacker computes $k^e$ and checks it against $c_2$, so the real key is trivially distinguishable from random.]

*Fix*: $k = H(R)$ with $H$ a random oracle. *Proof sketch* (hybrids):
+ Inline the protocol: $(c_1, c_2, k) = ((N, e), R^e, H(R))$.
+ Program the oracle so that $H(R) := k$ for a fresh random $k$. The attacker only notices if it queries $H(R)$.
+ Replace $R^e$ by a random $C$ and let the oracle recognise the special input by checking $A^e = C$, which is $L_"rsa".$Check$(A)$.
+ By the RSA assumption, Check always returns false, so $k$ is independent of everything else and we have reached $L_"ke-rand"$.
