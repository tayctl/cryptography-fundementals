#import "../helpers.typ": *

= Week 9: Digital Signatures

#idx("Digital signatures")*Problem:* MACs need every verifier to have the secret key. For software updates, every user could then forge updates. Signatures are *MACs for the public-key setting*.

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

$(v k, s k) <- "KeyGen"()$, $sigma <- "Sign"(s k, m)$, ${top, bot} <- "Ver"(v k, m, sigma)$. *Uses:* MitID, authenticated channels (TLS certificates), software integrity, cryptocurrency transactions.

== Security (SUF-CMA)

#libs(
  lib("sig-real")[$(v k, s k) <- "KeyGen"()$ \ $"GetVK"()$: return $v k$ \ $"Getsig"(m)$: \ #ind return $Sigma".""Sign"(s k, m)$ \ $"Versig"(m, sigma)$: \ #ind return $Sigma".""Ver"(v k, m, sigma)$],
  $approx$,
  lib("sig-fake")[$(v k, s k) <- "KeyGen"()$, $S := emptyset$ \ $"GetVK"()$: return $v k$ \ $"Getsig"(m)$: \ #ind $sigma := Sigma".""Sign"(s k, m)$ \ #ind $S := S union {(m, sigma)}$; return $sigma$ \ $"Versig"(m, sigma)$: \ #ind return $(m, sigma) in S$],
)

#idx("SUF-CMA")Attacker chooses which messages get signed. Versig is the only way to distinguish, i.e. needs a *forgery* (replays don't count). Called *strong unforgeability under chosen-message attack*, same for MACs.

#idx("Non-repudiation")#note[*Non-repudiation:* only the owner of $s k$ can sign, so a valid $(m, sigma)$ under a $v k$ tied to an identity proves they signed $m$. MACs can't do this since both parties have the key.]

== RSA Signatures

#idx("Textbook RSA")*Textbook RSA:* $sigma = "Bwd"(m) = m^d$, verify $m = "Fwd"(sigma) = sigma^e$.

#attack("textbook RSA forgeries")[
  + *No-message forgery:* pick any $sigma$, set $m = sigma^e$. $(m, sigma)$ is valid.
  + *Multiplicativity:* to forge on $m$, ask for signatures on $m_1$ and $m_2 = m dot m_1^(-1)$. Then $sigma_1 sigma_2 = (m_1 m_2)^d = m^d$.
]

#definition("RSA-FDH (full-domain hash)")[
  $H : {0,1}^(ast.basic) -> ZZ_N^(ast.basic)$. *Sign*: $sigma = "Bwd"(H(m)) = H(m)^d$. *Verify*: $H(m) =^? "Fwd"(sigma) = sigma^e$.
]

#idx("Random oracle model (ROM)")Same RSA key works for encryption and signing. In the ROM, $H(m)$ is uniform in $ZZ_N^(ast.basic)$.

*Proof sketch* ($L_"sig-real" approx L_"sig-fake"$, $H$ random oracle):
+ Record every signed pair in $S$ (nothing changes).
+ Versig accepts pairs in $S$ directly (correctness).
+ Reject $(m', sigma)$ if $(m, sigma) in S$ with $m != m'$. That's a *hash collision*, negligible probability.
+ Anything else Versig accepts is an $e$-th root of a fresh random $H(m)$, which breaks RSA ($L_"rsa-real" approx L_"rsa-ideal"$). So we reach $L_"sig-fake"$.
