#import "../helpers.typ": *

= Week 10: Diffie–Hellman in General Groups and X3DH

== Active Attacks on DH

#attack("man-in-the-middle")[
  #align(center, table(
    columns: 5,
    stroke: none,
    align: center + horizon,
    inset: 3pt,
    [*Alice*], [], [*Eve*], [], [*Bob*],
    [], send($g^a$), [], send($g^r$), [],
    [], recv($g^s$), [], recv($g^b$), [],
    [$k_1 = g^(a s)$], [], [knows $k_1, k_2$], [], [$k_2 = g^(r b)$],
  ))
  Eve decrypts with one key, re-encrypts with the other. Passive security (indistinguishable keys given the transcript) says nothing about this, need *authentication*.
]

== Generalising to Groups

#definition("Group")[
  $(G, dot)$ with an associative operation, a neutral element $e$ and inverses. Examples: $(ZZ_n, +)$ and $(ZZ_p^(ast.basic), times)$.
]

#idx("Cyclic group")DH, DLOG, CDH and DDH work in *any* cyclic group of prime order $q$ where DLOG is hard: $a, b <- ZZ_q$, $A = g^a$, $B = g^b$, $k = g^(a b)$. Libraries as in Week 8 with $ZZ_p^(ast.basic)$ replaced by $G$.

#idx("Elliptic curves")#note[*Note:* in $ZZ_p^(ast.basic)$ elements need thousands of bits. *Elliptic curves* (NIST curves, Curve25519) give 128-bit security with elements of only $approx 256$ bits.]

== Elliptic Curves

#grid(
  columns: (1fr, 1.3fr),
  gutter: 10pt,
  align: horizon,
  cetz.canvas(length: 0.9cm, {
    import cetz.draw: *
    let f(x) = calc.sqrt(calc.max(0, x * x * x - x + 1))
    let x0 = -1.3247
    let xs = range(0, 121).map(i => x0 + calc.pow(i / 120, 2) * (1.9 - x0))
    line((-1.8, 0), (2.2, 0), stroke: 0.4pt + gray)
    line((0, -2.6), (0, 2.6), stroke: 0.4pt + gray)
    line(..xs.rev().map(x => (x, f(x))), ..xs.map(x => (x, -f(x))), stroke: 1pt + nord10)
    line((-1.7, 1), (2, 1), stroke: (paint: nord15, dash: "dashed"))
    line((1, 1), (1, -1), stroke: (paint: gray, dash: "dotted"))
    for (p, l, a) in (((-1, 1), $P$, "south"), ((0, 1), $Q$, "south"), ((1, 1), $R'$, "south"), ((1, -1), $P + Q$, "north-west")) {
      circle(p, radius: 0.07, fill: black)
      content(p, l, anchor: a, padding: 0.12)
    }
  }),
  [
    #idx("Elliptic curves")#idx("Point at infinity")$E : Y^2 = X^3 + a X + b mod p$ ($p != 2, 3$), plus a *point at infinity* $cal(O)$ as identity.

    *Adding $P_1 + P_2$:* draw line through them, slope $lambda = (y_2 - y_1) slash (x_2 - x_1)$. It hits $E$ in a third point, then *reflect* it:
    $ x_3 = lambda^2 - x_1 - x_2, quad y_3 = lambda(x_1 - x_3) - y_1 $
    *Doubling* ($P + P$): use the tangent slope instead.

    *Example:* $Y^2 = X^3 - X + 1$ over $RR$.
  ],
)

#idx("Scalar multiplication")#idx("ECDLP")*Scalar multiplication:* $m P = P + dots + P$ ($m$ times). *ECDLP:* given $E(bb(F)_p)$, $P$, $m P$, hard to find $m$.

== Key Exchange for Messaging: X3DH

#idx("X3DH")#idx("Forward security")#idx("Post-compromise security")Server relays messages, recipient might be offline.
#align(center, table(
  columns: 2,
  stroke: 0.5pt + nord4,
  inset: 5pt,
  align: left,
  [*Need*], [mutual authentication, asynchronous operation],
  [*Nice to have*], [*forward security* (past messages are safe after a key leak), \ *post-compromise security* (future messages are safe again once the attacker loses access)],
))

*Idea:* authentication needs long-term keys, FS/PCS need short-term keys. So combine several DH runs, $k = H(k_1 || k_2 || dots)$. Leaking one $k_i$ doesn't reveal $k$.

#idx("Identity key")#idx("One-time prekey")Keys on server: *identity* key $I K$ (once per user), *medium-term* key $M K$ (replaced periodically), *one-time* keys $E K$ (uploaded in batches).

#dg(
  spacing: (40mm, 7mm),
  node((0, 0), $I K_A$), node((0, 1.5), $E K_A$),
  node((1, 0), $I K_B$), node((1, 1), $M K_B$), node((1, 2), $E K_B$),
  edge((0, 0), (1, 1), $k_1$, label-pos: 0.25),
  edge((0, 1.5), (1, 0), $k_2$, label-pos: 0.25),
  edge((0, 1.5), (1, 1), $k_3$, label-pos: 0.75, label-side: right),
  edge((0, 1.5), (1, 2), $k_4$, label-pos: 0.6, label-side: right, "--"),
)

$k_1 = "DH"(I K_A, M K_B)$ authenticates Alice, $k_2 = "DH"(E K_A, I K_B)$ authenticates Bob, $k_3$ (and $k_4$ if there's a one-time key) gives FS and PCS. Then $k = H(k_1 || k_2 || k_3 (|| k_4))$.

#attack("malicious server")[Server can give Bob its own key instead of $I K_A$. No CA, so Signal and WhatsApp show a *safety number* users can compare manually.]
