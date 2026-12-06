#import "../helpers.typ": *

= Week 5: Message Authentication Codes

*Problem:* CPA-secure encryption is malleable, $c = "Enc"(k, m)$ can be turned into a valid $c'$ for a related $m'$. *Idea:* make any change detectable.

#dg(
  spacing: (16mm, 6mm),
  tnode((0, 0), $m$),
  node((1, 0), [MAC]),
  tnode((1, -1), $k$),
  node((3, 0), [MAC]),
  tnode((3, -1), $k$),
  tnode((4, 0), [$top$ / $bot$]),
  edge((0, 0), (1, 0), "->"),
  edge((1, -1), (1, 0), "->"),
  edge((1, 0), (3, 0), $m, t$, "->", label-side: left),
  edge((3, -1), (3, 0), "->"),
  edge((3, 0), (4, 0), "->"),
)

#idx("MAC (message authentication code)")#idx("Integrity")*MAC scheme:* $"KeyGen"()$ and $"MAC"(k, m) -> t$. Verify by recomputing the tag and comparing (so no "un-MAC"). Gives *integrity*, not *confidentiality*. Still needs a shared key.

#definition("MAC security")[
  #libs(
    lib("mac-real")[$k <- "KeyGen"()$ \ $"Gettag"(m in M)$: \ #ind return $"MAC"(k, m)$ \ $"Checktag"(m in M, t in T)$: \ #ind return $"MAC"(k, m) == t$],
    $approx$,
    lib("mac-fake")[$k <- "KeyGen"()$, $S := emptyset$ \ $"Gettag"(m in M)$: \ #ind $t := "MAC"(k, m)$ \ #ind $S := S union {(m, t)}$; return $t$ \ $"Checktag"(m in M, t in T)$: \ #ind return $(m, t) in S$],
  )
]

#idx("Forgery")Only way to distinguish is a *forgery*: valid tag on a new $(m, t)$. Intuition is guessing a random value:

#libs(
  lib("left")[$r <- {0,1}^lambda$ \ $"Guess"(g)$: return $g == r$],
  $approx$,
  lib("right")[$"Guess"(g)$: return false],
)

#idx("Cookies (MAC example)")#idx("2FA codes")*Uses:* tamper-proof HTTP cookies (can't change `LOGIN: Bob` with $t = "MAC"(k, "Bob")$ to Charlie), 2FA codes $t = "MAC"(k, "date" || "time")$.

== MACs from PRFs

#idx("MAC from PRF")#theorem[If $F$ is a secure PRF with $"out" = lambda$, then $"MAC"(k, m) = F(k, m)$ is a secure MAC.]

*Note:* converse is false. $F(k, m) || 0 dots 0$ and $F(k, m) || m$ are secure MACs but not PRFs. A MAC only has to be *unpredictable*, which is weaker than random.

== Longer Messages

#attack("ECB-MAC")[Tag each block separately, $(t_1, t_2)$. Then $(t_2, t_1)$ is a valid tag for $(m_2, m_1)$.]

#idx("CBC-MAC")*CBC-MAC:* like CBC encryption with $"IV" = 0$, only output the last block.

#dg(
  spacing: (10mm, 6mm),
  tnode((1, 0), $m_1$), tnode((2, 0), $m_2$), tnode((3, 0), $m_ell$),
  node((1, 1), $F_k$), xnode((2, 1)), xnode((3, 1)),
  node((2, 2), $F_k$), node((3, 2), $F_k$),
  tnode((4, 2), $t$),
  edge((1, 0), (1, 1), "->"),
  edge((2, 0), (2, 1), "->"), edge((3, 0), (3, 1), "->"),
  edge((1, 1), (2, 1), "->"),
  edge((2, 1), (2, 2), "->"), edge((3, 1), (3, 2), "->"),
  edge((2, 2), (2.5, 2), (2.5, 1), (3, 1), "..>"),
  edge((3, 2), (4, 2), "->"),
)

#theorem[If $F$ is a PRF with $"in" = "out" = lambda$, CBC-MAC is secure for $M = {0,1}^(lambda ell)$ with $ell$ *fixed*.]

#attack("CBC-MAC length extension")[If length can vary, tags on short messages can be extended into a forgery on a longer one. #idx("ECBC-MAC")*Fix:* ECBC-MAC encrypts the final value again with a second key.]

== Encrypt-then-MAC $=>$ CCA security

#idx("Encrypt-then-MAC")#idx("CCA security")CCA is realistic: servers decrypt attacker-supplied data and say whether it parsed (iMessage attack). Libraries $L_"cca-L"$, $L_"cca-R"$ as in Week 4.

#dg(
  spacing: (14mm, 6mm),
  tnode((0, 0), $m$),
  node((1, 0), $E."Enc"$), tnode((1, -1), $k_e$),
  node((2.5, 0), $M."MAC"$), tnode((2.5, -1), $k_m$),
  tnode((4, 0), $(c, t)$),
  edge((0, 0), (1, 0), "->"),
  edge((1, -1), (1, 0), "->"),
  edge((1, 0), (2.5, 0), $c$, "->"),
  edge((2.5, -1), (2.5, 0), "->"),
  edge((2.5, 0), (4, 0), "->"),
  edge((1, 0), (1, 1), (4, 1), (4, 0), "->"),
)

#theorem[If $E$ is IND-CPA and $M$ is an unforgeable MAC with $E.C subset.eq M.M$, then Encrypt-then-MAC is IND-CCA. *Dec* checks $M."MAC"(k_m, c) = t$ first and aborts otherwise.]

#note[*Note:* why not MAC the plaintext? A MAC only has to be unpredictable, not private, so $"MAC"(k_m, m)$ can leak info about $m$.]
