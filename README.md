# Cryptography Fundamentals – Notes

Weekly lecture notes for Cryptography Fundamentals, written in [Typst](https://typst.app).

## Layout

- `main.typ` – entry point, includes every week
- `Chapters/week-n.typ` – notes for week *n*
- `helpers.typ` – library boxes, protocol tables and diagram shortcuts
- `preamble.typ` – page template and theorem environments
- `Slides/` – the original lecture slides (git-ignored, not redistributed)

## Build

```sh
typst compile main.typ      # produces main.pdf
typst watch main.typ        # rebuilds on save
```

Requires Typst 0.15. The packages (cetz, fletcher, ctheorems, …) download automatically on first build.

## Licence

Released under the [WTFPL](LICENSE) (Do What The Fuck You Want To Public License, v2): do what you want with it.
