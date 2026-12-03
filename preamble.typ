// ── Imports ─────────────────────────────────────────────────
#import "@preview/ctheorems:1.1.3": *
#import "@preview/cetz:0.3.4" as cetz
#import "@preview/cetz-plot:0.1.1"
#import "@preview/fletcher:0.5.8": diagram, edge, node
#import "@preview/curryst:0.6.0": (
  prooftree, rule as prule, rule-set as prule-set,
)

// Nord Colour Theme
#let nord0 = rgb("#2E3440")
#let nord1 = rgb("#3B4252")
#let nord4 = rgb("#D8DEE9")
#let nord5 = rgb("#E5E9F0")
#let nord6 = rgb("#ECEFF4")
#let nord7 = rgb("#8FBCBB")
#let nord9 = rgb("#81A1C1")
#let nord10 = rgb("#5E81AC")
#let nord14 = rgb("#A3BE8C")
#let nord15 = rgb("#B48EAD")

// Math Enviroments
#let theorem = thmbox(
  "theorem",
  "Theorem",
  fill: rgb("#CFE0F2"),
  stroke: nord10,
)
#let lemma = thmbox("lemma", "Lemma", fill: rgb("#D6E4F3"), stroke: nord9)
#let definition = thmbox(
  "definition",
  "Definition",
  fill: rgb("#D2E5C4"),
  stroke: nord14,
)
#let corollary = thmbox(
  "corollary",
  "Corollary",
  fill: rgb("#E1D0E9"),
  stroke: nord15,
)
#let example = thmbox("example", "Example", fill: rgb("#CFE7E6"), stroke: nord7)

// ── Document template ───────────────────────────────────────
#let project(body) = {
  set page(
    margin: 2cm,
    numbering: "1 of 1",
    header: context {
      if counter(page).get().first() == 1 {
        grid(
          columns: (1fr, 1fr),
          align: (left, right),
          [Sebastian F. Taylor], [Computer Science Modelling (02141)],
        )
      }
    },
  )

  set text(font: "IBM Plex Serif")
  show raw: set text(font: "BlexMono Nerd Font")
  set heading(numbering: "1.1")
  set par(justify: true)

  show: thmrules.with(qed-symbol: $square$)
  show math.ast: math.dot.c

  body
}
