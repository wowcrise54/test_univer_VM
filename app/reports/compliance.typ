#let report = json(bytes(sys.inputs.report))
#let summary = report.summary
#let title = "Отчет по критическим уязвимостям"
#let scope = if report.scope == "internet" {
  "внешний (10.255.0.0/16)"
} else {
  "пользовательские устройства и серверы организации"
}

#set document(title: title)
#set page(paper: "a4", flipped: true, margin: 12mm)
#set text(font: "Noto Sans", lang: "ru", size: 7.5pt, hyphenate: false)
#set par(leading: 2pt, spacing: 2mm)

#let padding = 2mm
#let cell(value, width) = {
  if value == none { return [] }
  // Explicit breaks keep identifiers copyable without invisible separator characters.
  let wrap(word) = {
    let limit = width - 2 * padding
    if measure(text(word.text)).width <= limit { return word.text }
    let lines = ()
    let line = ""
    for cluster in word.text.clusters() {
      if measure(text(line + cluster)).width > limit {
        lines.push(line)
        line = ""
      }
      line += cluster
    }
    lines.push(line)
    lines.join("\n")
  }
  text(str(value).replace(regex("\\S+"), wrap))
}

#let report-table(widths, headers, rows) = context align(center, table(
  columns: widths,
  align: left + top,
  stroke: 0.3pt + rgb("#aab7c4"),
  inset: (x: padding, y: 1.6mm),
  fill: (_, y) => if y == 0 { rgb("#1f4e78") } else if calc.even(y) { rgb("#f3f6f8") },
  table.header(repeat: true, ..headers.map(label => text(fill: white, label))),
  ..rows.map(row => row.zip(widths).map(pair => cell(..pair))).flatten(),
))

#align(center, text(size: 16pt, title))
#v(8mm)
Контур: #scope

Дата оценки: #report.date. Допустимый возраст результатов: #summary.freshness_days календарных дней.
#v(2mm)
#report-table(
  (95mm, 35mm),
  ("Показатель", "Значение"),
  (
    ("Активов всего", summary.assets_total),
    ("Со свежим сканированием", summary.fresh_assets),
    ("Не соответствует свежести", summary.stale_assets),
    ("Активов с критическими уязвимостями", summary.affected_assets),
    ("Критических находок", summary.critical_findings),
  ),
)

#v(3mm)
#text(size: 12pt)[Критические уязвимости]
#v(1mm)
#report-table(
  (34mm, 26mm, 28mm, 42mm, 32mm, 80mm, 15mm),
  ("Актив", "IP", "Тип", "Дата сканирования", "CVE/ID", "Уязвимость", "CVSS"),
  report.findings,
)

#pagebreak()
#text(size: 12pt)[Не соответствует требованиям по свежести]
#v(1mm)
#report-table(
  (38mm, 28mm, 35mm, 34mm, 45mm, 25mm, 50mm),
  ("Актив", "IP", "Тип", "Категория", "Дата сканирования", "Возраст, дней", "Причина"),
  report.stale,
)
