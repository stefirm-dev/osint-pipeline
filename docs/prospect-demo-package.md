# Prospect Demo Package

This package supports the CyberCynics / DiogeNIS2 OSINT Exposure Report offer
before any real scan is approved or run.

## Purpose

Use this package to show prospects what an OSINT Exposure Report looks like,
how findings are presented, and how inventory, module status, and remediation
notes are structured.

The demo is synthetic only. No real company was scanned, no real client data is
included, and no real third-party domain is used. A real report is generated
only after manual review and written authorization from the client or asset
owner.

## Demo Report Positioning

Romanian-first copy:

```text
Acesta este un exemplu sintetic de OSINT Exposure Report. Nu a fost scanată
nicio companie reală. Domeniul, IP-urile, constatările, inventarul și statusul
modulelor sunt exemple documentare, create pentru a arăta formatul raportului.

Un raport real este rulat manual de CyberCynics / DiogeNIS2 doar după revizuire
și autorizare scrisă pentru domeniul companiei.
```

English fallback copy:

```text
This is a synthetic OSINT Exposure Report sample. No real company was scanned.
The domain, IPs, findings, inventory, and module status entries are
documentation-only examples created to show the report format.

A real report is run manually by CyberCynics / DiogeNIS2 only after review and
written authorization for the company domain.
```

Website button/link wording:

```text
Vezi exemplu sintetic de raport
```

English fallback:

```text
View synthetic sample report
```

Avoid button or link text that suggests an anonymous scan, instant scan, free
scan, or self-serve report.

## What The Demo May Include

- Synthetic domain only, such as `example.test`.
- Documentation IP ranges only, such as `192.0.2.0/24`.
- Synthetic findings.
- Synthetic inventory.
- Synthetic module statuses, including successful, skipped, or failed states.
- Synthetic authorization text that clearly identifies the report as a demo.
- The branded compact CyberCynics PDF style.

## What The Demo Must Not Include

- No real company names.
- No real target domains.
- No real emails.
- No real clients.
- No real third-party domains.
- No real leaked credentials.
- No API-key-derived enrichment.
- No HIBP validation claim.
- No generated output committed unless it is explicitly sanitized and approved.
- No wording that implies anonymous, instant, or self-serve scanning is
  available.

## Prospect Flow

1. Prospect sees or downloads the synthetic demo report.
2. Prospect submits a request for their organization and domain.
3. Stefan or a manual operator reviews the requester, company, domain, role,
   business email, and authorization path.
4. Written authorization is confirmed.
5. The real report is run manually with `--authorized-by` preserving the written
   authorization basis.
6. API-backed modules are used only if explicitly approved for that engagement.
7. The report is reviewed by the operator before delivery.
8. The report is delivered in a sales call, consulting context, or paid
   assessment.
9. Generated artifacts are retained or cleaned up according to the agreed
   workflow.

## Website Copy Block

Romanian:

```text
Vezi cum arată un OSINT Exposure Report înainte de orice evaluare reală.

Exemplul de raport este complet sintetic: nu a fost scanată nicio companie
reală, iar domeniul, IP-urile, constatările și inventarul sunt doar exemple
documentare. Raportul arată structura livrabilului: rezumat executiv, constatări
prioritizate, inventar de expunere, statusul modulelor și pași de remediere.

Pentru un raport real, trimite domeniul companiei tale pentru revizuire manuală.
Evaluarea se rulează doar după confirmarea autorizării scrise.
```

Button/link:

```text
Vezi exemplu sintetic de raport
```

English:

```text
See what an OSINT Exposure Report looks like before any real assessment.

The sample report is fully synthetic: no real company was scanned, and the
domain, IPs, findings, and inventory are documentation-only examples. The report
shows the delivery structure: executive summary, prioritized findings, exposure
inventory, module status, and remediation steps.

For a real report, submit your company domain for manual review. The assessment
is run only after written authorization is confirmed.
```

Button/link:

```text
View synthetic sample report
```

## Outreach Attachment Wording

Romanian:

```text
Atașez un exemplu sintetic de OSINT Exposure Report ca să vezi formatul
livrabilului. Nu a fost scanată nicio companie reală; domeniul, IP-urile,
constatările și inventarul sunt exemple documentare. Dacă este util, următorul
pas este o discuție scurtă despre domeniul companiei tale și despre autorizarea
necesară înainte de orice raport real.
```

English:

```text
I am attaching a synthetic OSINT Exposure Report sample so you can review the
delivery format. No real company was scanned; the domain, IPs, findings, and
inventory are documentation-only examples. If useful, the next step is a short
conversation about your company domain and the authorization required before any
real report is generated.
```

## Internal Checklist After Prospect Replies

- Verify the company name.
- Verify the requested domain belongs to or is controlled by the organization.
- Verify the requester name, role, and business email.
- Confirm the requester is authorized or can obtain written authorization from
  the asset owner.
- Confirm written authorization before any real scan.
- Preserve the authorization basis for `--authorized-by`.
- Decide whether API-backed modules are approved for this engagement.
- Keep HIBP deferred unless it is separately approved and validated for the
  engagement.
- Run only the approved scope.
- Review skipped and failed module states before delivery.
- Deliver the report only in the agreed sales, consulting, or paid-assessment
  context.
- Retain or clean up generated artifacts according to the authorization
  workflow and operator checklist.
- Do not commit generated PDFs, generated JSON reports, client data, or files
  under `output/`.

## Future Optional Task

A Romanian-language PDF report variant is a possible Phase 12 candidate. It is
not implemented yet.

Until that work is explicitly planned and built, the prospect demo package
should use Romanian website/outreach copy around the existing branded compact
PDF report rather than implying that a Romanian PDF template already exists.
