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

// ── Index ───────────────────────────────────────────────────
// #idx("Term") or #idx("Term", sub: "Subterm") marks the current page.
#let idx(term, sub: none) = [#metadata((term: term, sub: sub))<idx>]

// Prints the collected index: grouped by first letter, page numbers link back.
#let make-index(cols: 2) = context {
  let groups = (:)
  for e in query(<idx>) {
    let key = e.value.term
    let g = groups.at(key, default: (pages: (), subs: (:)))
    let pg = counter(page).at(e.location()).first()
    let entry = (pg: pg, loc: e.location())
    if e.value.sub == none {
      g.pages.push(entry)
    } else {
      let s = e.value.sub
      g.subs.insert(s, g.subs.at(s, default: ()) + (entry,))
    }
    groups.insert(key, g)
  }
  let pages(list) = {
    let seen = ()
    let out = ()
    for x in list {
      if x.pg not in seen {
        seen.push(x.pg)
        out.push(link(x.loc, str(x.pg)))
      }
    }
    out.join(", ")
  }
  let sortkey(k) = lower(k)
  let keys = groups.keys().sorted(key: sortkey)
  set par(justify: false, hanging-indent: 1em, spacing: 0.45em)
  set text(size: 9.5pt)
  columns(cols, {
    let letter = none
    for k in keys {
      let first = upper(k.clusters().first())
      if first.match(regex("^[0-9]")) != none { first = "0–9" }
      if first != letter {
        letter = first
        v(0.6em, weak: true)
        block(sticky: true, text(weight: "bold", fill: nord10, first))
      }
      let g = groups.at(k)
      par[#k#if g.pages.len() > 0 [, #pages(g.pages)]]
      for s in g.subs.keys().sorted(key: sortkey) {
        pad(left: 1em, par[#s, #pages(g.subs.at(s))])
      }
    }
  })
}

// Math Enviroments
#let _theorem = thmbox(
  "theorem",
  "Theorem",
  fill: rgb("#CFE0F2"),
  stroke: nord10,
)
#let _lemma = thmbox("lemma", "Lemma", fill: rgb("#D6E4F3"), stroke: nord9)
#let _definition = thmbox(
  "definition",
  "Definition",
  fill: rgb("#D2E5C4"),
  stroke: nord14,
)
#let _corollary = thmbox(
  "corollary",
  "Corollary",
  fill: rgb("#E1D0E9"),
  stroke: nord15,
)
// Wrap the environments so a named one ("Luby–Rackoff") lands in the index.
#let _indexed(env) = (..args) => {
  let p = args.pos()
  if p.len() > 1 and type(p.first()) == str { idx(p.first()) }
  env(..args)
}
#let theorem = _indexed(_theorem)
#let lemma = _indexed(_lemma)
#let definition = _indexed(_definition)
#let corollary = _indexed(_corollary)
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
