#import "../helpers.typ": *

= Week 12: The Quantum Threat

#align(center, table(
  columns: 3,
  stroke: 0.5pt + nord4,
  inset: 5pt,
  align: left,
  [], [*Classical*], [*Quantum*],
  [State], [bits $x in {0,1}^n$], [unit vector $lr(| psi chevron.r) in CC^(2^n)$],
  [Operations], [logic gates], [quantum gates (unitary matrices)],
))

#idx("Quantum computing")Hardware: superconducting circuits, photons, cold atoms, trapped ions, (maybe) topological qubits. Applications: chemistry simulation, maybe optimisation, and *breaking crypto*.

== What Breaks?

#align(center, table(
  columns: 2,
  stroke: 0.5pt + nord4,
  inset: 5pt,
  align: left,
  [*Broken by quantum*], [*Believed safe*],
  [RSA (factoring)], [LWE / lattices (Week 11)],
  [Diffie–Hellman, ElGamal (DLOG)], [AES, hashes (with large enough parameters)],
  [Elliptic-curve DH (ECDLP)], [code-based, hash-based schemes],
))

#idx("Post-quantum cryptography")So basically all public-key crypto in wide use until recently, i.e. every new TLS connection and anything publicly verifiable.

#attack("Shor's algorithm")[Factoring $N = p q$:
  + Pick random $1 < a < N$. If $gcd(a, N) != 1$, found a factor.
  + Find the *period* $r$ of $f(x) = a^x mod N$, i.e. $f(x + r) = f(x)$.
  + If $r$ is even and $a^(r slash 2) != plus.minus 1 mod N$, output $gcd(a^(r slash 2) - 1, N)$.

  #idx("Quantum Fourier transform")Only step 2 is hard classically. *Quantum Fourier transform* samples the period in $O(log ell)$ instead of $O(ell)$. Same idea solves discrete logs.
]

== When Should We Worry?

#align(center, cetz.canvas(length: 1cm, {
  import cetz.draw: *
  set-style(content: (padding: 0pt))
  rect((0, 1), (3.5, 1.6), fill: nord5, stroke: 0.5pt)
  content((1.75, 1.3), text(9pt)[$y$: time to migrate])
  rect((3.5, 1), (9.8, 1.6), fill: nord7.lighten(40%), stroke: 0.5pt)
  content((6.2, 1.3), text(9pt)[$x$: secrets must last], anchor: "west")
  rect((0, 0), (6, 0.6), fill: rgb("#F6E3E3"), stroke: 0.5pt)
  content((3, 0.3), text(9pt)[$z$: until a quantum computer])
  line((6, -0.3), (6, 1.9), stroke: (paint: rgb("#BF616A"), dash: "dashed"))
  content((6, -0.35), text(8pt)[secrets revealed], anchor: "north")
  line((0, -0.1), (10.3, -0.1), mark: (end: ">"), stroke: 0.5pt)
  content((10.4, -0.1), text(8pt)[time], anchor: "west")
}))

#theorem("Mosca")[If $x + y > z$, worry. If $x > z$ or $y > z$, you're in big trouble.]

$y$: migrations are slow (e.g. WEP $->$ WPA). $x$ depends on the data (GDPR data, maybe a lifetime). $z$: hard to say.

#attack("store now, decrypt later")[Record encrypted traffic now, decrypt it once a quantum computer exists. So confidentiality is already at risk.]

#idx("NIST post-quantum standards")#idx("Post-quantum cryptography")*Are we prepared?* NIST has standardised post-quantum schemes, more coming (FIPS 206 / FN-DSA, code-based KEM HQC). Growing share of web traffic already uses post-quantum key exchange, and Signal has post-quantum confidentiality.
