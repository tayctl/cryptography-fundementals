// Shared helpers for the weekly notes: library boxes, protocol tables, diagrams.
#import "preamble.typ": *

// Indentation inside pseudocode
#let ind = h(1.1em)

// A library box in the style of the slides / Joy of Cryptography.
// lib("ots-real")[...]       -> L_ots-real
// lib("cca-L", sup: $Sigma$) -> L^Sigma_cca-L
#let lib(name, sup: none, body) = {
  let title = if sup == none { $L_(#name)$ } else { $L^(#sup)_(#name)$ }
  if not name.starts-with("hyb") { idx("Libraries", sub: name) }
  box(stack(
    spacing: 2pt,
    align(center, title),
    block(
      stroke: 0.6pt + nord0,
      inset: 7pt,
      radius: 2pt,
      breakable: false,
      {
        set text(size: 8.5pt)
        set par(justify: false, leading: 0.5em)
        set align(left)
        body
      },
    ),
  ))
}

// Put libraries (and relation symbols) side by side, centred.
#let libs(..items) = align(center, block(breakable: false, grid(
  columns: items.pos().len(),
  column-gutter: 8pt,
  align: top,
  ..items.pos().map(i => if type(i) == str or type(i) == content and i.func() == math.equation {
    pad(top: 2.2em, text(13pt, i))
  } else { i }),
)))

// Protocol between two parties. Rows are given as triples.
#let protocol(a, b, ..rows) = align(center, block(breakable: false, table(
  columns: (auto, 9em, auto),
  stroke: none,
  align: (right, center, left),
  inset: 4pt,
  table.hline(stroke: 0.5pt),
  [*#a*], [], [*#b*],
  table.hline(stroke: 0.5pt),
  ..rows.pos(),
  table.hline(stroke: 0.5pt),
)))
#let send(lbl) = stack(spacing: 3pt, lbl, $stretch(->, size: #8em)$)
#let recv(lbl) = stack(spacing: 3pt, lbl, $stretch(<-, size: #8em)$)

// Small "attack" callout
#let attack(title, body) = block(
  width: 100%,
  inset: 7pt,
  radius: 2pt,
  fill: rgb("#F6E3E3"),
  stroke: (left: 2pt + rgb("#BF616A")),
  breakable: false,
)[#idx("Attacks", sub: title)*Attack: #title.* #body]

// Small "note" callout
#let note(body) = block(
  width: 100%,
  inset: 7pt,
  radius: 2pt,
  fill: nord6,
  stroke: (left: 2pt + nord9),
  breakable: false,
  body,
)

// Diagram node shorthands
// Default diagram settings (rectangular nodes)
#let dg(..args) = align(center, diagram(node-stroke: 0.6pt, node-shape: rect, spacing: (11mm, 7mm), ..args))

#let xnode(pos) = node(pos, $xor$, shape: circle, inset: 1.5pt)
#let tnode(pos, body) = node(pos, body, stroke: none)
