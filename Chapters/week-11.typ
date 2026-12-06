#import "../helpers.typ": *

= Week 11: Learning With Errors and Regev's PKE

#idx("Public-key encryption (PKE)")#note[*Warm-up:* (1) Unconditionally secure PKE is impossible: an unbounded attacker can derive $s k$ from $p k$. (2) Deterministic PKE is never IND-CPA: encrypt $m_L$ yourself with $p k$ and compare.]

== LWE

#idx("LWE (learning with errors)")#idx("Gaussian elimination")#idx("Discrete Gaussian")$bold(A) bold(s) = bold(b) mod p$ is easy with *Gaussian elimination*. Add noise, $bold(A) bold(s) + bold(e) = bold(b)$ with small $bold(e)$, and elimination multiplies and adds up the errors until they swamp everything. Errors come from the *discrete Gaussian* $q_sigma (z) = d_sigma (z) slash sum_(z' in ZZ) d_sigma (z')$.

#libs(
  lib("s-LWE-real")[$bold(A) <- ZZ_p^(ell times n)$, $bold(s) <- ZZ_p^n$, $bold(e) <- q_sigma^ell$ \ $bold(b) := bold(A) bold(s) + bold(e) mod p$ \ $"GetSample"()$: return $(bold(A), bold(b))$ \ $"Guess"(bold(s)')$: return $bold(s) == bold(s)'$],
  $approx$,
  lib("s-LWE-ideal")[$bold(A) <- ZZ_p^(ell times n)$, $bold(s) <- ZZ_p^n$, $bold(e) <- q_sigma^ell$ \ $bold(b) := bold(A) bold(s) + bold(e) mod p$ \ $"GetSample"()$: return $(bold(A), bold(b))$ \ $"Guess"(bold(s)')$: return 0],
)

#libs(
  lib("d-LWE-real")[$bold(A) <- ZZ_p^(ell times n)$, $bold(s) <- ZZ_p^n$, $bold(e) <- q_sigma^ell$ \ $bold(b) := bold(A) bold(s) + bold(e) mod p$ \ $"GetSample"()$: return $(bold(A), bold(b))$],
  $approx$,
  lib("d-LWE-ideal")[$bold(A) <- ZZ_p^(ell times n)$, $bold(b) <- ZZ_p^ell$ \ $"GetSample"()$: return $(bold(A), bold(b))$],
)

#idx("Short-secret LWE")*Short secrets are fine:* $L_"d-shortLWE"$ (with $bold(s) <- q_sigma^n$) is also hard. Reduction $L^(ast.basic)$ splits a sample into $(bold(A)_1, bold(x)_1)$ with $bold(A)_1$ square and invertible, plus $(bold(A)_2, bold(x)_2)$, then outputs $bold(A)^(ast.basic) = -bold(A)_2 bold(A)_1^(-1)$, $bold(x)^(ast.basic) = bold(A)^(ast.basic) bold(x)_1 + bold(x)_2$.
- *Real:* $bold(x)^(ast.basic) = bold(A)^(ast.basic) bold(e)_1 + bold(e)_2$, an LWE sample with the short $bold(e)_1$ as secret.
- *Ideal:* $bold(x)_2$ is uniform, so it acts as a one-time pad and $bold(x)^(ast.basic)$ is uniform.

#attack("noiseless 'ElGamal with matrices'")[With $p k = bold(A) bold(s)$ and no error, Gaussian elimination gets $bold(s)$ straight from the public key.]

== Regev's Encryption

#definition("Regev PKE")[
  *KeyGen*: $bold(A) <- ZZ_p^(ell times n)$, $bold(s) <- q_sigma^n$, $bold(e) <- q_sigma^ell$, $bold(b) = bold(A) bold(s) + bold(e)$. Then $p k = (bold(A), bold(b))$ and $s k = bold(s)$. \
  *Enc*$(m in {0,1})$: $bold(r) <- q_sigma^ell$, $bold(f)_0 <- q_sigma^n$, $f_1 <- q_sigma$, and
  $ bold(c)_0 = bold(r)^T bold(A) + bold(f)_0^T, quad c_1 = bold(r)^T bold(b) + f_1 + m dot (p-1)/2 $
  *Dec*: $m' = round(2/p (c_1 - bold(c)_0^T bold(s) mod p))$.
]

#grid(
  columns: (1.4fr, 1fr),
  gutter: 10pt,
  align: horizon,
  [
    #idx("Regev PKE")*Correctness:*
    $ c_1 - bold(c)_0^T bold(s) = underbrace(bold(r)^T bold(e) + f_1 - bold(f)_0^T bold(s), "err (small)") + m dot (p-1)/2 $
    Near $0$ decodes to $m = 0$, near $p slash 2$ decodes to $m = 1$.

    *Security* (IND-CPA from decision-LWE): replace $p k$ with uniform (dLWE), then the ciphertext is uniform too (dLWE again, secret $bold(r)$).
  ],
  cetz.canvas(length: 1cm, {
    import cetz.draw: *
    circle((0, 0), radius: 1.3, stroke: 0.6pt)
    arc((0, 0), start: 55deg, stop: 125deg, radius: 1.3, anchor: "origin", stroke: 4pt + nord14)
    arc((0, 0), start: 235deg, stop: 305deg, radius: 1.3, anchor: "origin", stroke: 4pt + rgb("#D08770"))
    content((0, 1.3), $0$, anchor: "south", padding: 0.15)
    content((0, -1.3), $(p-1)/2$, anchor: "north", padding: 0.15)
    content((0.8, 1.45), text(8pt)[$m = 0$], anchor: "south-west")
    content((0.8, -1.45), text(8pt)[$m = 1$], anchor: "north-west")
    content((0, 0), $ZZ_p$)
  }),
)

== Making It Efficient

+ #idx("Lattice-based cryptography")#idx("Post-quantum cryptography")*Encrypt vectors:* matrix secret $bold(S)$, $bold(B) = bold(A) bold(S) + bold(E)$, encrypt $bold(m) in {0,1}^v$ at once.
+ *Bigger plaintexts:* $m in {0, dots, t-1}$, scaled by $(p-1) slash t$.
+ *Algebra:* replace $bold(A), bold(s), bold(e)$ with polynomials. Small keys, fast multiplication. This is the road to today's lattice standards.
