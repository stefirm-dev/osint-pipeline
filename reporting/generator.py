"""Report generation — renders a ScanReport into a branded PDF.

Uses Jinja2 for HTML templating and WeasyPrint for PDF conversion.
"""

from pathlib import Path

from core.models import ScanReport


def generate_report(
    report: ScanReport,
    output_path: Path,
    template_dir: Path,
) -> None:
    """Render *report* to a branded PDF via Jinja2 + WeasyPrint.

    Args:
        report: The completed ScanReport with scored findings.
        output_path: Destination path for the generated PDF.
        template_dir: Directory containing ``exposure_report.html``
            and its supporting assets.

    Raises:
        FileNotFoundError: If the template file is missing.
    """
    raise NotImplementedError("TODO: Phase 2")
