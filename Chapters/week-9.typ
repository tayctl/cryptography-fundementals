#import "../helpers.typ": *

= Week 9: Digital Signatures

MACs give authenticity and integrity, but every verifier needs the secret key. For software updates that would mean every user could forge updates. Signatures are *MACs for the public-key setting*.

#dg(
  spacing: (18mm, 6mm),
  tnode((0, 0), $m$),
  node((1, 0), [Sign]), tnode((1, -1), $s k$),
  node((3, 0), [Verify]), tnode((3, -1), $v k$),
  tnode((4, 0), [$top$ / $bot$]),
  edge((0, 0), (1, 0), "->"),
  edge((1, -1), (1, 0), "->"),
  edge((1, 0), (3, 0), $(m, sigma)$, "->", label-side: left),
  edge((3, -1), (3, 0), "->"),
  edge((3, 0), (4, 0), "->"),
)

$(v k, s k) <- "KeyGen"()$, $sigma <- "Sign"(s k, m)$, ${top, bot} <- "Ver"(v k, m, sigma)$. *Uses*: MitID, authenticated channels (TLS certificates), software integrity, cryptocurrency transactions.

== Security (SUF-CMA)

#libs(
  lib("sig-real")[$(v k, s k) <- "KeyGen"()$ \ $"GetVK"()$: return $v k$ \ $"Getsig"(m)$: \ #ind return $Sigma".""Sign"(s k, m)$ \ $"Versig"(m, sigma)$: \ #ind return $Sigma".""Ver"(v k, m, sigma)$],
  $approx$,
  lib("sig-fake")[$(v k, s k) <- "KeyGen"()$, $S := emptyset$ \ $"GetVK"()$: return $v k$ \ $"Getsig"(m)$: \ #ind $sigma := Sigma".""Sign"(s k, m)$ \ #ind $S := S union {(m, sigma)}$; return $sigma$ \ $"Versig"(m, sigma)$: \ #ind return $(m, sigma) in S$],
)

The attacker chooses which messages get signed. Versig is the only way to distinguish, which requires a *forgery* (replays don't count). This notion is called *strong unforgeability under chosen-message attack*, and it applies to MACs as well.

#note[*Non-repudiation*: since only the owner of $s k$ can sign, a valid $(m, sigma)$ under a $v k$ tied to an identity proves that they signed $m$. MACs can't offer this, because both parties hold the key.]

== RSA signatures

Textbook RSA: $sigma = "Bwd"(m) = m^d$, verify $m = "Fwd"(sigma) = sigma^e$.

#attack("textbook RSA forgeries")[
  + *No-message forgery*: pick any $sigma$, set $m = sigma^e$. Then $(m, sigma)$ is valid.
  + *Multiplicativity*: to forge on $m$, query signatures on $m_1$ and $m_2 = m dot m_1^(-1)$. Then $sigma_1 sigma_2 = (m_1 m_2)^d = m^d$.
]

#definition("RSA-FDH (full-domain hash)")[
  $H : {0,1}^(ast.basic) -> ZZ_N^(ast.basic)$. *Sign*: $sigma = "Bwd"(H(m)) = H(m)^d$. *Verify*: $H(m) =^? "Fwd"(sigma) = sigma^e$.
]

The same RSA key can be used for encryption and signing. In the random oracle model, $H(m)$ is a uniformly random element of $ZZ_N^(ast.basic)$.

*Proof sketch* ($L_"sig-real" approx L_"sig-fake"$, with $H$ as a random oracle):
+ Record every signed pair in $S$ (no change in behaviour).
+ Versig accepts pairs in $S$ directly (by correctness).
+ Reject $(m', sigma)$ when $(m, sigma) in S$ with $m != m'$. These would be *hash collisions*, which happen only with negligible probability.
+ Anything else Versig accepts is an $e$-th root of a fresh random $H(m)$. That breaks RSA ($L_"rsa-real" approx L_"rsa-ideal"$), so we reach $L_"sig-fake"$.
