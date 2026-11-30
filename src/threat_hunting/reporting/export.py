"""Export des rapports d'investigation : JSON (consommé par le frontend) et PDF."""

from pathlib import Path
from typing import Any

import orjson
from fpdf import FPDF


def save_json(report: dict[str, Any], path: str | Path) -> Path:
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(orjson.dumps(report, option=orjson.OPT_INDENT_2))
    return path


def _t(text: Any) -> str:
    """Les polices PDF standard sont en latin-1 : on remplace ce qui n'y est pas."""
    s = str(text).replace("→", "->").replace("’", "'").replace("–", "-").replace("—", "-")
    return s.encode("latin-1", "replace").decode("latin-1")


def to_pdf_bytes(report: dict[str, Any]) -> bytes:
    pdf = FPDF()
    pdf.set_auto_page_break(auto=True, margin=15)
    pdf.add_page()

    def h(title: str) -> None:
        pdf.ln(3)
        pdf.set_font("Helvetica", "B", 12)
        pdf.cell(0, 7, _t(title), new_x="LMARGIN", new_y="NEXT")
        pdf.set_font("Helvetica", "", 10)

    def p(text: Any) -> None:
        pdf.multi_cell(0, 5, _t(text), new_x="LMARGIN", new_y="NEXT")

    meta = report.get("meta", {})
    pdf.set_font("Helvetica", "B", 16)
    pdf.cell(0, 10, "Rapport d'investigation", new_x="LMARGIN", new_y="NEXT")
    pdf.set_font("Helvetica", "", 10)
    p(f"Mode : {meta.get('mode')}   |   Genere le : {meta.get('generated_at')}")
    p(f"Source : {meta.get('source')}")

    h("Resume")
    p(report.get("summary", ""))
    h("Conclusion du superviseur")
    p(f"{report.get('conclusion', '')} (confiance : {report.get('confidence')})")

    h("Comportements suspects")
    for b in report.get("suspicious_behaviors", []) or [{"behavior": "aucun"}]:
        p(f"- {b['behavior']} | alertes : {b.get('alert_count', 0)} | severite : {b.get('max_severity', '-')} "
          f"| confiance : {b.get('confidence', '-')} | sources : {', '.join(b.get('source_ips', []))}")

    h("Alertes et preuves")
    for a in report.get("alerts", []):
        p(f"- [{a.get('severity')}] {a.get('rule')} : {a.get('description')}")
        if a.get("evidence"):
            p(f"    preuves : {a['evidence']}")

    h("Hypotheses")
    for hyp in report.get("hypotheses", []):
        p(f"- {hyp.get('id')} {hyp.get('title')}")

    h("IOC et statut CTI")
    iocs = report.get("ioc_findings", [])
    for i in iocs[:30]:
        p(f"- {i.get('type')} {i.get('value')} : {i.get('cti_status')} {(i.get('cti') or {}).get('verdict', '')}")
    if len(iocs) > 30:
        p(f"... et {len(iocs) - 30} autre(s) (voir le JSON).")

    h("MITRE ATT&CK")
    for m in report.get("mitre_mappings", []) or [{"technique_id": "-", "technique_name": "aucune correspondance"}]:
        p(f"- {m.get('technique_id')} {m.get('technique_name')} ({m.get('confidence', '-')}) : {m.get('justification', '')}")

    h("Verifications de coherence")
    for c in report.get("consistency_checks", []) or [{"message": "Aucune incoherence relevee."}]:
        p(f"- {c['message']}")
    h("Recommandations")
    for r in report.get("recommendations", []):
        p(f"- {r}")
    h("Limites et incertitudes")
    for l in report.get("limitations", []):
        p(f"- {l}")
    return bytes(pdf.output())


def save_pdf(report: dict[str, Any], path: str | Path) -> Path:
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(to_pdf_bytes(report))
    return path