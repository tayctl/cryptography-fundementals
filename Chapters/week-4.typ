#import "../helpers.typ": *

= Week 4: Switching Lemma and Modes of Operation

== Birthday Bound

#idx("Collision")Only way to tell a random function from a random permutation: find a *collision*, $"Lookup"(x) = "Lookup"(x')$ with $x != x'$.

#lemma("Birthday bound")[
  For $q$ samples from a set of size $N$:
  $ "BirthdayProb"(q, N) = 1 - product_(i=1)^(q-1) (1 - i/N) <= (q(q-1))/(2N). $
  With $N = 2^lambda$ and $q$ polynomial, this is $<= 2^(-lambda + 2 log_2 q)$, which is negligible.
]

#lemma("PRP–PRF switching")[
  If $P$ is a PRP and $F$ a PRF with $"in" = "out" = lambda$, then $L^F_"prf-real" approx L^P_"prp-real"$. In proofs we can treat a block cipher as a PRF.
]

== Modes of Operation

#grid(
  columns: (1fr, 1fr, 1fr),
  gutter: 6pt,
  align: center,
  [
#idx("ECB mode")    *ECB*
    #dg(
      spacing: (7mm, 6mm),
      tnode((0, 0), $m_1$), tnode((1, 0), $m_2$),
      node((0, 1), $F_k$), node((1, 1), $F_k$),
      tnode((0, 2), $c_1$), tnode((1, 2), $c_2$),
      edge((0, 0), (0, 1), "->"), edge((1, 0), (1, 1), "->"),
      edge((0, 1), (0, 2), "->"), edge((1, 1), (1, 2), "->"),
    )
  ],
  [
#idx("CBC mode")    *CBC*
    #dg(
      spacing: (7mm, 6mm),
      tnode((0, 0), $"IV"$), tnode((1, 0), $m_1$), tnode((2, 0), $m_2$),
      xnode((1, 1)), xnode((2, 1)),
      node((1, 2), $F_k$), node((2, 2), $F_k$),
      tnode((0, 3), $c_0$), tnode((1, 3), $c_1$), tnode((2, 3), $c_2$),
      edge((0, 0), (0, 3), "->"),
      edge((0, 0), (0, 1), (1, 1), "->"),
      edge((1, 0), (1, 1), "->"), edge((2, 0), (2, 1), "->"),
      edge((1, 1), (1, 2), "->"), edge((2, 1), (2, 2), "->"),
      edge((1, 2), (1, 3), "->"), edge((2, 2), (2, 3), "->"),
      edge((1, 2), (1.5, 2), (1.5, 1), (2, 1), "->"),
    )
  ],
  [
#idx("CTR mode")    *CTR*
    #dg(
      spacing: (7mm, 6mm),
      tnode((0, 0), $r$), node((1, 0), $F_k (r)$), node((2, 0), $F_k (r+1)$),
      xnode((1, 1)), xnode((2, 1)),
      tnode((1.5, 1), $m_1$), tnode((2.5, 1), $m_2$),
      edge((1.5, 1), (1, 1), "->"), edge((2.5, 1), (2, 1), "->"),
      tnode((0, 2), $c_0$), tnode((1, 2), $c_1$), tnode((2, 2), $c_2$),
      edge((0, 0), (0, 2), "->"),
      edge((1, 0), (1, 1), "->"), edge((2, 0), (2, 1), "->"),
      edge((1, 1), (1, 2), "->"), edge((2, 1), (2, 2), "->"),
    )
  ],
)

#align(center, table(
  columns: 4,
  stroke: 0.5pt + nord4,
  inset: 5pt,
  align: left,
  [], [*ECB*], [*CBC*], [*CTR*],
  [Randomised], [no], [yes], [yes],
  [CPA-secure], [*never*], [yes], [yes],
  [Parallelisable], [yes], [no], [yes],
  [Pitfall], [leaks patterns], [predictable IV (BEAST)], [reused $r$ is fatal],
))

#attack("ECB pattern leakage")[Equal plaintext blocks give equal ciphertext blocks, so structure (e.g. of an image) shows through. Never use ECB.]

== CPA Security for Variable-Length Messages

#idx("CPA security")#libs(
  lib("cpa-L", sup: $Sigma$)[$k <- Sigma".""KeyGen"()$ \ $"CTXT"(m_L, m_R in Sigma"."M)$: \ #ind if $|m_L| != |m_R|$ return $bot$ \ #ind return $Sigma".""Enc"(k, m_L)$],
  $approx$,
  lib("cpa-R", sup: $Sigma$)[$k <- Sigma".""KeyGen"()$ \ $"CTXT"(m_L, m_R in Sigma"."M)$: \ #ind if $|m_L| != |m_R|$ return $bot$ \ #ind return $Sigma".""Enc"(k, m_R)$],
)

#idx("CPA\$ security (real-or-random)")*Note:* without the length check, attacker just picks $|m_L| != |m_R|$. Real-or-random version:

#libs(
  lib("cpa$-real", sup: $Sigma$)[$k <- Sigma".""KeyGen"()$ \ $"CTXT"(m in Sigma"."M)$: \ #ind return $Sigma".""Enc"(k, m)$],
  $approx$,
  lib("cpa$-rand", sup: $Sigma$)[$"CTXT"(m in Sigma"."M)$: \ #ind $c <- Sigma"."C(|m|)$ \ #ind return $c$],
)

#idx("Length leakage")#idx("Padding")#note[*Note:* length leaks. In encrypted voice calls, packet lengths can give away words, language and speaker, hence padding. Crypto tells you in which setting it is secure; you have to check you're in it.]

== CTR is CPA\$-Secure (Proof Sketch)

+ #idx("CTR mode")$L_"cpa$-real"$ $equiv$ a version that records all counter values used in a set $R$.
+ $approx$ sample $r$ avoiding $"Extend"(R, ell)$, so no counter ever repeats (via $L_"samp-L" approx L_"samp-R"$, i.e. "sample uniformly" vs "sample from ${0,1}^B without R$").
+ $approx$ by PRP–PRF switching plus the PRF definition, replace every $F_k (r+i)$ with a fresh random $t_i$.
+ $equiv$ $t_i xor m_i$ is just a random block (OTP) $equiv L_"cpa$-rand"$.

== Malleability $->$ CCA

#idx("Malleability")#attack("bit flipping")[In CTR, $c_1 xor Delta$ decrypts to $m_1 xor Delta$. So "Transfer 100 DKK to Espresso House" can become something very different. CPA security says nothing about active attackers.]

#idx("CCA security")#libs(
  lib("cca-L", sup: $Sigma$)[$k <- Sigma".""KeyGen"(), S := emptyset$ \ $"CTXT"(m_L, m_R)$: \ #ind if $|m_L| != |m_R|$ return $bot$ \ #ind $c <- Sigma".""Enc"(k, m_L)$ \ #ind $S := S union {c}$; return $c$ \ $"Decrypt"(c in Sigma"."C)$: \ #ind if $c in S$ return $bot$ \ #ind return $Sigma".""Dec"(k, c)$],
  $approx$,
  lib("cca-R", sup: $Sigma$)[$k <- Sigma".""KeyGen"(), S := emptyset$ \ $"CTXT"(m_L, m_R)$: \ #ind if $|m_L| != |m_R|$ return $bot$ \ #ind $c <- Sigma".""Enc"(k, m_R)$ \ #ind $S := S union {c}$; return $c$ \ $"Decrypt"(c in Sigma"."C)$: \ #ind if $c in S$ return $bot$ \ #ind return $Sigma".""Dec"(k, c)$],
)
