"""Generación del informe de Hermes-IAM con ``fpdf2``.

El informe se construye íntegramente en memoria y se devuelve como ``bytes``
para que la API pueda servirlo con ``HttpResponse`` sin tocar disco. Incluye
fecha de generación, objetivo, ``risk_score`` sobre 100, decisión, referencias
OWASP/CISA KEV, ``ai_diagnosis`` y ``remediation`` del hallazgo.

``render_text_report`` produce exactamente el mismo contenido en texto plano
(UTF-8): es el respaldo cuando ``fpdf2`` no está instalado o falla, de modo
que el reporte descargable nunca deja de generarse.
"""

from __future__ import annotations

import re
from datetime import datetime, timezone
from typing import Any, Iterable

try:
    from fpdf import FPDF
except ImportError:  # pragma: no cover - entorno sin fpdf2
    FPDF = None  # type: ignore[assignment,misc]

#: Nombre de archivo del informe PDF.
PDF_REPORT_FILENAME = "hermes-iam-report.pdf"
#: Nombre de archivo del informe de texto (respaldo sin ``fpdf2``).
TEXT_REPORT_FILENAME = "hermes-iam-report.txt"

#: Objetivo por defecto del informe.
DEFAULT_REPORT_OBJECTIVE = "Reporte de seguridad de identidades"

#: Referencias por defecto cuando el llamador no aporta unas concretas.
DEFAULT_OWASP_REFERENCES: tuple[str, ...] = (
    "OWASP Top 10:2025 - A01:2025 Broken Access Control",
    "OWASP Top 10:2025 - A07:2025 Identification and Authentication Failures",
)

#: Referencias CISA KEV por defecto.
DEFAULT_CISA_KEV_REFERENCES: tuple[str, ...] = (
    "CISA KEV - Known Exploited Vulnerabilities Catalog "
    "(https://www.cisa.gov/known-exploited-vulnerabilities-catalog)",
)

#: Caracteres de control que no aportan contenido (se conservan ``\n`` y ``\t``).
_CONTROL_CHARS_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")
_CRLF_RE = re.compile(r"\r\n?")


def _as_text(value: object) -> str:
    """Convierte cualquier valor a texto seguro (``None`` -> cadena vacía).

    Se eliminan los caracteres de control distintos de salto de línea y
    tabulador: no son visibles en el informe y un byte de control dentro de
    una cadena PDF puede invalidar el archivo para lectores estrictos.
    """
    if value is None:
        return ""
    return _CONTROL_CHARS_RE.sub("", _CRLF_RE.sub("\n", str(value)))


def _latin1(value: object) -> str:
    """Adapta el texto a latin-1 (las fuentes core de fpdf2 no admiten más)."""
    return _as_text(value).encode("latin-1", "replace").decode("latin-1")


def _references(
    items: Iterable[str] | None, fallback: tuple[str, ...]
) -> list[str]:
    """Normaliza una lista de referencias, usando el fallback si queda vacía."""
    if items is None:
        return list(fallback)
    cleaned = [str(item).strip() for item in items if str(item).strip()]
    return cleaned or list(fallback)


def _report_context(
    *,
    objective: str,
    risk_score: float,
    decision: str,
    ai_diagnosis: str,
    remediation: str | None,
    owasp_references: Iterable[str] | None,
    cisa_kev_references: Iterable[str] | None,
    generated_at: datetime | None,
) -> dict[str, Any]:
    """Normaliza los datos del informe compartidos por el PDF y el texto."""
    try:
        score = float(risk_score)
    except (TypeError, ValueError):
        score = 0.0
    score = max(0.0, min(100.0, score))

    moment = generated_at or datetime.now(timezone.utc)
    if moment.tzinfo is None:
        moment = moment.replace(tzinfo=timezone.utc)
    moment_text = moment.astimezone(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")

    return {
        "objective": _as_text(objective),
        "risk_score": score,
        "decision": _as_text(decision),
        "ai_diagnosis": _as_text(ai_diagnosis),
        "remediation": _as_text(remediation),
        "owasp_references": _references(owasp_references, DEFAULT_OWASP_REFERENCES),
        "cisa_kev_references": _references(cisa_kev_references, DEFAULT_CISA_KEV_REFERENCES),
        "generated_at_text": moment_text,
    }


def _write_paragraph(pdf: FPDF, text: str, size: int = 10, bold: bool = False) -> None:
    """Escribe un párrafo con ajuste de línea y avance vertical."""
    pdf.set_font("Helvetica", "B" if bold else "", size)
    pdf.set_x(pdf.l_margin)
    pdf.multi_cell(pdf.epw, 6, _latin1(text))


def _write_section(pdf: FPDF, title: str, body: str) -> None:
    """Escribe una sección con encabezado y cuerpo."""
    pdf.set_font("Helvetica", "B", 12)
    pdf.set_x(pdf.l_margin)
    pdf.multi_cell(pdf.epw, 8, _latin1(title))
    _write_paragraph(pdf, body or "Sin información disponible.")
    pdf.ln(2)


def _write_bullets(pdf: FPDF, items: Iterable[str]) -> None:
    """Escribe una lista de viñetas simples."""
    pdf.set_font("Helvetica", "", 10)
    for item in items:
        text = _latin1(item).strip()
        if text:
            pdf.set_x(pdf.l_margin)
            pdf.multi_cell(pdf.epw, 6, _latin1(f"- {text}"))


def generate_pdf_report(
    *,
    objective: str = DEFAULT_REPORT_OBJECTIVE,
    risk_score: float = 0.0,
    decision: str = "ALLOW",
    ai_diagnosis: str = "",
    remediation: str | None = None,
    owasp_references: Iterable[str] | None = None,
    cisa_kev_references: Iterable[str] | None = None,
    generated_at: datetime | None = None,
) -> bytes:
    """Construye el informe PDF y lo devuelve como ``bytes``.

    :param objective: Objetivo o alcance del informe.
    :param risk_score: Puntuación de riesgo (se normaliza al rango 0-100).
    :param decision: Decisión del motor (ALLOW / REQUIRE_MFA / ...).
    :param ai_diagnosis: Diagnóstico generado por la IA.
    :param remediation: Remediación recomendada.
    :param owasp_references: Referencias OWASP; por defecto las del módulo.
    :param cisa_kev_references: Referencias CISA KEV; por defecto las del módulo.
    :param generated_at: Fecha de generación; por defecto ``now`` en UTC.
    :return: Contenido binario del PDF.
    :raises RuntimeError: si ``fpdf2`` no está instalado en el entorno.
    """
    if FPDF is None:  # pragma: no cover - entorno sin fpdf2
        raise RuntimeError("fpdf2 no está instalado; no se puede generar el PDF.")

    report = _report_context(
        objective=objective,
        risk_score=risk_score,
        decision=decision,
        ai_diagnosis=ai_diagnosis,
        remediation=remediation,
        owasp_references=owasp_references,
        cisa_kev_references=cisa_kev_references,
        generated_at=generated_at,
    )

    pdf = FPDF(orientation="P", unit="mm", format="A4")
    pdf.set_auto_page_break(auto=True, margin=15)
    pdf.add_page()

    pdf.set_font("Helvetica", "B", 16)
    pdf.set_x(pdf.l_margin)
    pdf.multi_cell(pdf.epw, 10, _latin1("Hermes-IAM - Reporte de seguridad"))
    pdf.ln(2)

    _write_paragraph(pdf, f"Fecha de generación: {report['generated_at_text']}")
    _write_paragraph(pdf, f"Objetivo: {report['objective']}")
    _write_paragraph(pdf, f"Risk score: {report['risk_score']:.1f}/100", bold=True)
    _write_paragraph(pdf, f"Decisión: {report['decision']}", bold=True)
    pdf.ln(4)

    _write_section(pdf, "Diagnóstico IA (ai_diagnosis)", report["ai_diagnosis"])
    _write_section(
        pdf,
        "Remediación (remediation)",
        report["remediation"] or "Sin remediación propuesta.",
    )

    pdf.set_font("Helvetica", "B", 12)
    pdf.set_x(pdf.l_margin)
    pdf.multi_cell(pdf.epw, 8, _latin1("Referencias OWASP"))
    _write_bullets(pdf, report["owasp_references"])
    pdf.ln(2)

    pdf.set_font("Helvetica", "B", 12)
    pdf.set_x(pdf.l_margin)
    pdf.multi_cell(pdf.epw, 8, _latin1("Referencias CISA KEV"))
    _write_bullets(pdf, report["cisa_kev_references"])

    return bytes(pdf.output())


def render_text_report(
    *,
    objective: str = DEFAULT_REPORT_OBJECTIVE,
    risk_score: float = 0.0,
    decision: str = "ALLOW",
    ai_diagnosis: str = "",
    remediation: str | None = None,
    owasp_references: Iterable[str] | None = None,
    cisa_kev_references: Iterable[str] | None = None,
    generated_at: datetime | None = None,
) -> str:
    """Mismo informe que ``generate_pdf_report``, en texto plano UTF-8.

    Acepta exactamente los mismos argumentos para que la API pueda degradar
    de PDF a texto sin adaptar los datos. La remediación se incluye íntegra
    (conserva sus saltos de línea y bloques Markdown).
    """
    report = _report_context(
        objective=objective,
        risk_score=risk_score,
        decision=decision,
        ai_diagnosis=ai_diagnosis,
        remediation=remediation,
        owasp_references=owasp_references,
        cisa_kev_references=cisa_kev_references,
        generated_at=generated_at,
    )

    def section(title: str, body: str) -> list[str]:
        return [title, "-" * len(title), body or "Sin información disponible.", ""]

    lines = [
        "Hermes-IAM - Reporte de seguridad",
        "=" * 34,
        f"Fecha de generación: {report['generated_at_text']}",
        f"Objetivo: {report['objective']}",
        f"Risk score: {report['risk_score']:.1f}/100",
        f"Decisión: {report['decision']}",
        "",
        *section("Diagnóstico IA (ai_diagnosis)", report["ai_diagnosis"]),
        *section("Remediación (remediation)", report["remediation"] or "Sin remediación propuesta."),
        "Referencias OWASP",
        "-" * 17,
        *[f"- {item}" for item in report["owasp_references"]],
        "",
        "Referencias CISA KEV",
        "-" * 20,
        *[f"- {item}" for item in report["cisa_kev_references"]],
    ]
    return "\n".join(lines) + "\n"


__all__ = [
    "DEFAULT_CISA_KEV_REFERENCES",
    "DEFAULT_OWASP_REFERENCES",
    "DEFAULT_REPORT_OBJECTIVE",
    "PDF_REPORT_FILENAME",
    "TEXT_REPORT_FILENAME",
    "generate_pdf_report",
    "render_text_report",
]
