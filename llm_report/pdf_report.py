# llm_report/pdf_report.py
from pathlib import Path
from reportlab.lib.pagesizes import A4
from reportlab.pdfgen import canvas
from textwrap import wrap


def _draw_wrapped_text(c: canvas.Canvas, text: str, x: int, y: int, max_width_chars: int = 100, line_height: int = 14) -> int:
    """
    Draw text with simple word-wrapping. Returns the new y position after drawing.
    """
    for line in text.splitlines():
        for wrapped in wrap(line, max_width_chars):
            if y < 40:  # new page if too low
                c.showPage()
                y = A4[1] - 40
            c.drawString(x, y, wrapped)
            y -= line_height
    return y


def generate_pdf_report(report: dict, output_path: Path) -> None:
    """
    Generate a PDF summary from llm-report.json-like structure.

    report = {
      "summary": str,
      "status": str,
      "kpis": {...},
      "suggestions": [...],
      "details": { ... }
    }
    """
    c = canvas.Canvas(str(output_path), pagesize=A4)
    width, height = A4

    y = height - 40
    x = 40

    # Title
    c.setFont("Helvetica-Bold", 16)
    c.drawString(x, y, "Static Analysis & Security Report")
    y -= 30

    # Status
    c.setFont("Helvetica", 12)
    status = report.get("status", "UNKNOWN")
    c.drawString(x, y, f"Status: {status}")
    y -= 20

    # Summary
    summary = report.get("summary", "")
    c.setFont("Helvetica-Bold", 12)
    c.drawString(x, y, "Summary:")
    y -= 16
    c.setFont("Helvetica", 11)
    y = _draw_wrapped_text(c, summary, x, y)

    # KPIs
    k = report.get("kpis", {}) or {}
    y -= 10
    c.setFont("Helvetica-Bold", 12)
    c.drawString(x, y, "KPIs:")
    y -= 16
    c.setFont("Helvetica", 11)
    for key, value in k.items():
        if y < 40:
            c.showPage()
            y = height - 40
        c.drawString(x, y, f"- {key}: {value}")
        y -= 14

    # Suggestions
    suggestions = report.get("suggestions", []) or []
    y -= 10
    c.setFont("Helvetica-Bold", 12)
    c.drawString(x, y, "Suggestions:")
    y -= 16
    c.setFont("Helvetica", 11)
    if not suggestions:
        c.drawString(x, y, "- (none)")
        y -= 14
    else:
        for s in suggestions:
            y = _draw_wrapped_text(c, f"- {s}", x, y)

    c.showPage()
    c.save()
