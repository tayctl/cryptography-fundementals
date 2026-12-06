#import "../helpers.typ": *

= Week 3: Block Ciphers

#align(center, table(
  columns: 4,
  stroke: 0.5pt + nord4,
  inset: 5pt,
  [*Cipher*], [*Key $lambda$*], [*Block $B$*], [*Status*],
  [#idx("DES")DES (1975)], [56], [64], [broken (brute force)],
  [#idx("3DES")3DES], [168], [64], [legacy only],
  [AES], [128/192/256], [128], [use this],
))

== AES

#idx("AES")State is 16 bytes, written as a $4 times 4$ byte matrix. AES-128 does 10 rounds with round keys $k_0, dots, k_10$ from *key expansion*. Start with $m xor k_0$, then each round is:

#dg(
  spacing: (8mm, 6mm),
  tnode((0, 0), [state]),
  node((1, 0), [SubBytes]),
  node((2, 0), [ShiftRows]),
  node((3, 0), [MixColumns]),
  xnode((4, 0)),
  tnode((4, 1), $k_i$),
  tnode((5, 0), [state$'$]),
  edge((0, 0), (1, 0), "->"),
  edge((1, 0), (2, 0), "->"),
  edge((2, 0), (3, 0), "->"),
  edge((3, 0), (4, 0), "->"),
  edge((4, 1), (4, 0), "->"),
  edge((4, 0), (5, 0), "->"),
)

- #idx("S-box")#idx("AES")#idx("AES")*SubBytes:* S-box, byte-wise inversion in $bb(F)_(2^8)$ (with $0 |-> 0$). *Only non-linear step.*
- *ShiftRows / MixColumns:* rotate each row, multiply each column by an invertible matrix. Both linear. MixColumns skipped in round 10.
- Every step is invertible, which is why AES is a permutation.

#note[*Exercise:* remove any one step and AES breaks. E.g. without SubBytes the whole cipher is linear, so just solve it with linear algebra.]

== Feistel Networks: PRF $->$ PRP

#idx("Feistel network")Naive idea $F'(k, m) = F(k, m) xor m$ isn't necessarily invertible. Instead split input into halves $(x, y)$ and use round $F^(ast.basic)(k, x, y) = (y, x xor F(k, y))$:

#dg(
  spacing: (14mm, 8mm),
  tnode((0, 0), $x$),
  tnode((2, 0), $y$),
  xnode((0, 1)),
  node((1, 1), $F(k, dot)$),
  tnode((0, 3), $x' = y$),
  tnode((2, 3), $y' = x xor F(k, y)$),
  edge((0, 0), (0, 1), "->"),
  edge((2, 0), (2, 1), (1, 1), "->"),
  edge((1, 1), (0, 1), "->"),
  edge((0, 1), (0, 2), (2, 2.4), (2, 3), "->"),
  edge((2, 1), (2, 2), (0, 2.4), (0, 3), "->"),
)

*Inverting:* given $(x', y')$, compute $(y' xor F(k, x'), x') = (x, y)$. Works even if $F$ isn't invertible.

#theorem("Luby–Rackoff")[
  If $F : {0,1}^lambda times {0,1}^lambda -> {0,1}^lambda$ is a secure PRF, then 3 Feistel rounds with independent keys give a secure PRP.
]

#idx("DES")*Example:* DES is a 16-round Feistel network. More rounds since its round function isn't a perfect PRF.

#attack("brute force on DES")[56-bit key is small enough to search exhaustively. DES only survives as 3DES in legacy systems. When in doubt, use AES.]
