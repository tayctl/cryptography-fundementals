#import "../helpers.typ": *

= How-To: Security Proofs and Reductions

Three types of question come up again and again: *break* a scheme, *prove* a scheme secure with hybrids, or *reduce* one problem to another.

== Showing Insecurity (Attacks)

#idx("Distinguisher")#idx("Proof techniques")*Recipe:*
+ Write a poly-time distinguisher $A$ that calls the library's procedures.
+ Compute $Pr[A compose L_"left" = 1]$ and $Pr[A compose L_"right" = 1]$.
+ Show the difference is *non-negligible* (e.g. $1$, $1 slash 2$, $1 - 2^(-lambda)$).

#idx("Deterministic encryption")*Example:* any deterministic Enc is not CPA-secure. Pick $m != m'$ of equal length:

#libs(
  box(stroke: 0.6pt + nord0, inset: 7pt, radius: 2pt)[
    #set text(size: 8.5pt)
    $A$: \
    #ind $c_1 := "CTXT"(m, m)$ \
    #ind $c_2 := "CTXT"(m, m')$ \
    #ind return $c_1 == c_2$
  ],
)

In $L_"cpa-L"$ both are $"Enc"(k, m)$, so the output is always 1. In $L_"cpa-R"$ we get $c_2 = "Enc"(k, m') != c_1$ (by correctness), so the output is always 0. *Advantage* $= 1$.

#note[*Note:* only one distinguisher is needed for insecurity. A security proof has to cover *all* poly-time $A$.]

== Hybrid Proofs ($L_"real" approx L_"ideal"$)

#idx("Hybrid proof")#idx("Proof techniques")*Idea:* change $L_"real"$ in small steps until it is $L_"ideal"$. Each step is either $equiv$ (same behaviour) or $approx$ (by an assumption or a negligible bad event). Transitivity glues them together:
$ L_"real" equiv L_"hyb-1" approx L_"hyb-2" equiv dots approx L_"ideal" $

#align(center, table(
  columns: 3,
  stroke: 0.5pt + nord4,
  inset: 5pt,
  align: left,
  [*Step*], [*Gives*], [*Why*],
  [Inline, rename, reorder, remove unused code], $equiv$, [same input/output behaviour],
  [*Factor out*: $L = L' compose L_"x-real"$], $equiv$, [just moving code into a sub-library],
  [*Swap*: $L' compose L_"x-real" -> L' compose L_"x-ideal"$], $approx$, [assumption $x$, plus $L'$ is poly-time (composition)],
  [*Bad event*: e.g. sample avoiding a set $R$], $approx$, [bad event has negligible probability (birthday bound)],
  [OTP: $t xor m$ with fresh uniform $t$], $equiv$, [uniform, independent of $m$],
))

#idx("Factoring out (sub-libraries)")#note[*Rule for factoring out:* the secret (e.g. key $k$) may *only* be used through the sub-library's interface. If $L'$ also touches $k$ directly, you can't swap.]

*Example:* $"Enc"(k, m) = (r, F(k, r) xor m)$ with $r <- {0,1}^lambda$ and $F$ a PRF is CPA\$-secure.

*Step 1 (factor out the PRF, $equiv$):*
#libs(
  lib("cpa$-real")[$k <- {0,1}^lambda$ \ $"CTXT"(m)$: \ #ind $r <- {0,1}^lambda$ \ #ind $x := F(k, r) xor m$ \ #ind return $(r, x)$],
  $equiv$,
  lib("hyb-1")[$"CTXT"(m)$: \ #ind $r <- {0,1}^lambda$ \ #ind $x := "Lookup"(r) xor m$ \ #ind return $(r, x)$],
  $compose$,
  lib("prf-real", sup: $F$)[$k <- {0,1}^lambda$ \ $"Lookup"(x)$: \ #ind return $F(k, x)$],
)

*Step 2 (swap, $approx$ by PRF security):* replace $L_"prf-real"$ with $L_"prf-rand"$ and inline it:
#libs(
  lib("hyb-2")[$T :=$ empty \ $"CTXT"(m)$: \ #ind $r <- {0,1}^lambda$ \ #ind if $T[r]$ undefined: \ #ind #ind $T[r] <- {0,1}^"out"$ \ #ind return $(r, T[r] xor m)$],
  $approx$,
  lib("hyb-3")[$T :=$ empty, $R := emptyset$ \ $"CTXT"(m)$: \ #ind $r <- {0,1}^lambda without R$ \ #ind $R := R union {r}$ \ #ind $T[r] <- {0,1}^"out"$ \ #ind return $(r, T[r] xor m)$],
)

*Step 3 (bad event, $approx$):* $L_"hyb-3"$ only differs if $r$ repeats. After $q$ queries that has probability $<= q^2 slash 2^lambda$, which is negligible (via $L_"samp-L" approx L_"samp-R"$).

*Step 4 (OTP, $equiv$):* $T[r]$ is now always fresh, so $T[r] xor m$ is uniform. Then undo step 3 ($approx$) to get $L_"cpa$-rand"$, where both $r$ and $x$ are random. #h(1fr) $square$

== Reductions (Contrapositive)

#idx("Reduction")#idx("Proof techniques")*Goal:* "if $Y$ is hard then $X$ is secure". *Proof:* if $A$ breaks $X$, build $B$ that breaks $Y$.

#dg(
  spacing: (18mm, 6mm),
  node((0, 0), [$A$ (breaks $X$)]),
  node((1.4, 0), [$B$: simulates $X$'s library \ using the $Y$-instance], inset: 6pt),
  node((2.8, 0), $L_Y$),
  edge((0, 0), (1.4, 0), [queries], "<->", label-side: left),
  edge((1.4, 0), (2.8, 0), [instance], "<->", label-side: left),
)

*Recipe:*
+ $B$ gets a challenge from $L_Y$ (e.g. $(g, g^a, g^b)$).
+ $B$ *embeds* the challenge into what it shows $A$, answering $A$'s queries itself.
+ $B$ turns $A$'s output into an answer for $L_Y$.
+ Check: $B$ is poly-time, $A$'s view is (almost) identical to the real game, and the advantage is non-negligible.

*Example (Week 8):* DLOG easy $=>$ CDH easy. $B$ gets $(g, A, B)$ from $L_"cdh"$, gives $(g, A)$ to the DLOG solver, gets $a$, and returns $B^a = g^(a b)$.

#idx("Programming the random oracle")*Random-oracle trick (Weeks 7 and 9):* $B$ answers $A$'s hash queries itself, so it can *see* every query (e.g. spot $R$ with $R^e = C$) and *program* answers (e.g. $H(R) := k$).

== Checklist

- *Direction:* the attacker for the _scheme_ is turned into an attacker for the _assumption_, not the other way round.
- *Poly-time:* the reduction and $L'$ must run in polynomial time, otherwise composition doesn't apply.
- *Perfect simulation:* $A$ must not be able to tell that it is talking to $B$. Any difference must be a negligible bad event.
- *Number of hybrids:* polynomially many steps, each with negligible advantage, still gives negligible advantage in total.
- *Factoring out:* the key appears _only_ inside the sub-library.
