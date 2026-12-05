// Vorpruefung einer Inventar-CSV im Browser: Vorschau und Hinweise vor dem Upload.
// Die verbindliche Pruefung macht M3 beim Import (m3_risk/README.md, Abschnitt 6).

export const ASSET_TYPES = {
  server: 'Server', firewall: 'Firewall', vpn_gateway: 'VPN-Gateway', client: 'Client (Arbeitsplatz)',
  mail_server: 'Mailserver', database: 'Datenbank', web_application: 'Webanwendung', container_host: 'Container-Host',
  network_device: 'Netzwerkgerät', other: 'Sonstiges',
}

export const COMPONENT_TYPES = {
  application: 'Anwendung', operating_system: 'Betriebssystem', firmware: 'Firmware', library: 'Bibliothek',
  container_image: 'Container-Image', ai_model: 'KI-Modell', cloud_service: 'Cloud-Dienst', other: 'Sonstiges',
}

// Spaltenbeschreibung fuer die Hilfe auf der Seite
export const COLUMNS = [
  { name: 'asset_key', required: true, text: 'Eindeutiges Kürzel des Systems. Gleiches Kürzel = gleiches System.', example: 'fw-01' },
  { name: 'name', required: true, text: 'Anzeigename des Systems', example: 'Firewall Zentrale' },
  { name: 'asset_type', required: true, text: `Art des Systems: ${Object.keys(ASSET_TYPES).join(', ')}`, example: 'firewall' },
  { name: 'criticality', required: true, text: 'Wie wichtig das System ist: 1 (unwichtig) bis 5 (geschäftskritisch)', example: '5' },
  { name: 'internet_exposed', required: true, text: 'Aus dem Internet erreichbar? true oder false', example: 'true' },
  { name: 'product', required: true, text: 'Software auf dem System. Darf leer sein, wenn cpe23 gesetzt ist', example: 'FortiOS' },
  { name: 'vendor', required: false, text: 'Hersteller der Software', example: 'Fortinet' },
  { name: 'version', required: false, text: 'Version der Software. Ohne Version kann Argos nicht sicher sagen, ob sie betroffen ist', example: '7.2.4' },
  { name: 'component_type', required: false, text: `Art der Software: ${Object.keys(COMPONENT_TYPES).join(', ')}`, example: 'firmware' },
  { name: 'environment', required: false, text: 'production (Standard), staging oder test', example: 'production' },
  { name: 'owner_team', required: false, text: 'Zuständiges Team', example: 'IT-Security' },
  { name: 'vendor_country', required: false, text: 'Land des Herstellers als ISO-Kürzel (für Meldungen zu Sanktionen u. Ä.)', example: 'US' },
  { name: 'cpe23', required: false, text: 'Genaueste Angabe der Software im NVD-Format. Wenn gesetzt, gelten Hersteller und Produkt daraus', example: 'cpe:2.3:o:fortinet:fortios:7.2.4:*:*:*:*:*:*:*' },
]

const REQUIRED = ['asset_key', 'name', 'asset_type', 'criticality', 'internet_exposed']

// Einfacher CSV-Leser: Komma oder Semikolon (deutsches Excel), Felder in Anfuehrungszeichen
export function parseCsv(text) {
  const clean = text.replace(/^﻿/, '')
  const firstLine = clean.split(/\r?\n/, 1)[0] || ''
  const delimiter = (firstLine.match(/;/g) || []).length > (firstLine.match(/,/g) || []).length ? ';' : ','
  const rows = []
  let row = []
  let field = ''
  let quoted = false
  for (let i = 0; i < clean.length; i++) {
    const ch = clean[i]
    if (quoted) {
      if (ch === '"' && clean[i + 1] === '"') { field += '"'; i++ } else if (ch === '"') quoted = false
      else field += ch
    } else if (ch === '"') quoted = true
    else if (ch === delimiter) { row.push(field); field = '' }
    else if (ch === '\n' || ch === '\r') {
      if (ch === '\r' && clean[i + 1] === '\n') i++
      row.push(field); field = ''
      if (row.some((v) => v.trim() !== '')) rows.push(row)
      row = []
    } else field += ch
  }
  row.push(field)
  if (row.some((v) => v.trim() !== '')) rows.push(row)
  const header = (rows.shift() || []).map((h) => h.trim().toLowerCase())
  const records = rows.map((values, index) => ({
    line: index + 2,
    ...Object.fromEntries(header.map((h, j) => [h, (values[j] || '').trim()])),
  }))
  return { delimiter, header, records }
}

// Grobe Pruefung und Vergleich mit dem aktuellen Inventar
export function checkInventory({ header, records }, currentAssets) {
  const problems = []
  const missing = REQUIRED.filter((c) => !header.includes(c))
  if (!header.includes('product') && !header.includes('cpe23')) missing.push('product')
  if (missing.length) problems.push(`Pflichtspalten fehlen: ${missing.join(', ')}`)
  if (!records.length) problems.push('Die Datei enthält keine Zeilen unter der Kopfzeile.')

  if (!missing.length) {
    for (const r of records) {
      const where = `Zeile ${r.line}`
      if (!r.asset_key) problems.push(`${where}: asset_key fehlt`)
      if (r.asset_type && !ASSET_TYPES[r.asset_type]) problems.push(`${where}: asset_type „${r.asset_type}“ unbekannt`)
      if (!/^[1-5]$/.test(r.criticality)) problems.push(`${where}: criticality muss 1 bis 5 sein`)
      if (!/^(true|false)$/i.test(r.internet_exposed)) problems.push(`${where}: internet_exposed muss true oder false sein`)
      if (!r.product && !r.cpe23) problems.push(`${where}: product oder cpe23 angeben`)
      if (problems.length >= 15) break
    }
  }

  const systems = new Map()
  for (const r of records) if (r.asset_key && !systems.has(r.asset_key)) systems.set(r.asset_key, r.name || r.asset_key)
  const active = (currentAssets || []).filter((a) => a.is_active)
  const known = new Set((currentAssets || []).map((a) => a.asset_key))
  return {
    problems,
    systemCount: systems.size,
    softwareCount: records.length,
    newSystems: [...systems].filter(([key]) => !known.has(key)).map(([, name]) => name),
    keptSystems: active.filter((a) => systems.has(a.asset_key)).length,
    deactivated: active.filter((a) => !systems.has(a.asset_key)).map((a) => a.name),
  }
}
