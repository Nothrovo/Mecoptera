#!/usr/bin/env python3
"""Build the canonical Mecoptera Markdown into a SOC Lab-style DOCX locally."""

from __future__ import annotations

import argparse
import os
import re
import sys
import tempfile
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
DEFAULT_SOURCE = REPO_ROOT / "docs" / "TECHNICAL.md"
DEFAULT_DIAGRAM_DIR = REPO_ROOT / "docs" / "diagrams"
DEFAULT_OUTPUT = REPO_ROOT / "docs" / "TECHNICAL.docx"
REQUIRED_DIAGRAMS = (
    "mecoptera-deployment.png",
    "mecoptera-pipeline.png",
    "mecoptera-web-usage.png",
)
PNG_SIGNATURE = b"\x89PNG\r\n\x1a\n"
MAX_IMAGE_WIDTH_INCHES = 6.25
MAX_IMAGE_HEIGHT_INCHES = 6.4


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", type=Path, default=DEFAULT_SOURCE)
    parser.add_argument("--diagram-dir", type=Path, default=DEFAULT_DIAGRAM_DIR)
    parser.add_argument("--output", type=Path, default=DEFAULT_OUTPUT)
    parser.add_argument(
        "--sync",
        action="store_true",
        help="After a successful local build and validation, explicitly sync the unchanged Google Doc ID.",
    )
    parser.add_argument("--doc-id", help="Existing Google Doc ID; required with --sync.")
    parser.add_argument("--token-path", type=Path, help="Google OAuth token JSON; required with --sync.")
    return parser.parse_args()


def fail(message: str) -> "None":
    raise SystemExit(f"Documentation build failed: {message}")


def check_inputs(source: Path, diagram_dir: Path) -> dict[str, Path]:
    if not source.is_file():
        fail(f"source Markdown is missing: {source}")
    diagrams = {name: diagram_dir / name for name in REQUIRED_DIAGRAMS}
    missing = [str(path) for path in diagrams.values() if not path.is_file()]
    if missing:
        fail("required rendered diagrams are missing:\n  - " + "\n  - ".join(missing))
    invalid = []
    for path in diagrams.values():
        try:
            if path.read_bytes()[:8] != PNG_SIGNATURE:
                invalid.append(str(path))
        except OSError as exc:
            fail(f"cannot read diagram {path}: {exc}")
    if invalid:
        fail("rendered diagrams are not PNG files:\n  - " + "\n  - ".join(invalid))
    return diagrams


def import_docx():
    try:
        import docx as docx_module
        from docx import Document
        from docx.enum.table import WD_CELL_VERTICAL_ALIGNMENT, WD_TABLE_ALIGNMENT
        from docx.enum.text import WD_ALIGN_PARAGRAPH
        from docx.oxml import OxmlElement
        from docx.oxml.ns import qn
        from docx.shared import Cm, Inches, Pt, RGBColor
        from PIL import Image  # noqa: F401
    except ImportError:
        system_python = Path("/usr/bin/python3")
        if Path(sys.executable).resolve() != system_python and system_python.exists():
            os.execv(str(system_python), [str(system_python), str(Path(__file__).resolve()), *sys.argv[1:]])
        fail("python-docx and Pillow are required; install python-docx Pillow or run with /usr/bin/python3")
        raise AssertionError("unreachable")
    return {
        "docx": docx_module,
        "Document": Document,
        "WD_CELL_VERTICAL_ALIGNMENT": WD_CELL_VERTICAL_ALIGNMENT,
        "WD_TABLE_ALIGNMENT": WD_TABLE_ALIGNMENT,
        "WD_ALIGN_PARAGRAPH": WD_ALIGN_PARAGRAPH,
        "OxmlElement": OxmlElement,
        "qn": qn,
        "Cm": Cm,
        "Inches": Inches,
        "Pt": Pt,
        "RGBColor": RGBColor,
    }


class Builder:
    NAVY = "17365D"
    BLUE = "1F4E78"
    LIGHT_BLUE = "EFF6FF"
    AMBER = "FEF3C7"
    SILVER = "C0C0C0"
    LABEL = "F2F2F2"
    ALT = "F9FAFB"
    BORDER = "D1D5DB"
    TEXT = "1F2937"
    MUTED = "475569"

    def __init__(self, api: dict, source: Path, diagrams: dict[str, Path]):
        self.api = api
        self.source = source
        self.diagrams = diagrams
        self.document = api["Document"]()
        self.in_toc = False
        self._configure_document()

    def _xml(self, tag: str):
        return self.api["OxmlElement"](tag)

    def _qn(self, name: str):
        return self.api["qn"](name)

    def _shade(self, cell, fill: str) -> None:
        tc_pr = cell._tc.get_or_add_tcPr()
        shd = tc_pr.find(self._qn("w:shd"))
        if shd is None:
            shd = self._xml("w:shd")
            tc_pr.append(shd)
        shd.set(self._qn("w:fill"), fill)

    def _cell_margins(self, cell, top=80, start=100, bottom=80, end=100) -> None:
        tc_pr = cell._tc.get_or_add_tcPr()
        margins = tc_pr.first_child_found_in("w:tcMar")
        if margins is None:
            margins = self._xml("w:tcMar")
            tc_pr.append(margins)
        for edge, value in (("top", top), ("start", start), ("bottom", bottom), ("end", end)):
            element = margins.find(self._qn(f"w:{edge}"))
            if element is None:
                element = self._xml(f"w:{edge}")
                margins.append(element)
            element.set(self._qn("w:w"), str(value))
            element.set(self._qn("w:type"), "dxa")

    def _borders(self, cell, color: str = BORDER, size: str = "6", left_color: str | None = None) -> None:
        tc_pr = cell._tc.get_or_add_tcPr()
        borders = tc_pr.first_child_found_in("w:tcBorders")
        if borders is None:
            borders = self._xml("w:tcBorders")
            tc_pr.append(borders)
        for edge in ("top", "start", "bottom", "end", "insideH", "insideV"):
            element = borders.find(self._qn(f"w:{edge}"))
            if element is None:
                element = self._xml(f"w:{edge}")
                borders.append(element)
            element.set(self._qn("w:val"), "single")
            element.set(self._qn("w:sz"), "16" if edge == "start" and left_color else size)
            element.set(self._qn("w:color"), left_color if edge == "start" and left_color else color)

    def _keep_row_together(self, row) -> None:
        tr_pr = row._tr.get_or_add_trPr()
        if tr_pr.find(self._qn("w:cantSplit")) is None:
            tr_pr.append(self._xml("w:cantSplit"))

    def _repeat_header(self, row) -> None:
        tr_pr = row._tr.get_or_add_trPr()
        if tr_pr.find(self._qn("w:tblHeader")) is None:
            tr_pr.append(self._xml("w:tblHeader"))

    def _configure_document(self) -> None:
        doc = self.document
        section = doc.sections[0]
        section.top_margin = self.api["Cm"](1.9)
        section.bottom_margin = self.api["Cm"](1.8)
        section.left_margin = self.api["Cm"](2.1)
        section.right_margin = self.api["Cm"](2.1)

        normal = doc.styles["Normal"]
        normal.font.name = "Calibri"
        normal.font.size = self.api["Pt"](9.5)
        normal.font.color.rgb = self.api["RGBColor"].from_string(self.TEXT)
        normal.paragraph_format.space_after = self.api["Pt"](5)
        normal.paragraph_format.line_spacing = 1.08

        styles = {
            "Title": (26, self.NAVY, True, 2, 8),
            "Subtitle": (12, self.MUTED, False, 0, 4),
            "Heading 1": (17, self.NAVY, True, 12, 6),
            "Heading 2": (12.5, self.BLUE, True, 9, 4),
            "Heading 3": (10.5, self.BLUE, True, 6, 3),
        }
        for name, (size, color, bold, before, after) in styles.items():
            style = doc.styles[name]
            style.font.name = "Calibri"
            style.font.size = self.api["Pt"](size)
            style.font.bold = bold
            style.font.color.rgb = self.api["RGBColor"].from_string(color)
            style.paragraph_format.space_before = self.api["Pt"](before)
            style.paragraph_format.space_after = self.api["Pt"](after)
            style.paragraph_format.keep_with_next = True

        footer = section.footer.paragraphs[0]
        footer.alignment = self.api["WD_ALIGN_PARAGRAPH"].CENTER
        run = footer.add_run("SOC-DOC-MECOPTERA-001  •  INTERNAL  •  Version 1.0")
        run.font.name = "Calibri"
        run.font.size = self.api["Pt"](8)
        run.font.color.rgb = self.api["RGBColor"].from_string(self.MUTED)

        props = doc.core_properties
        props.title = "Mecoptera — Dokumentasi Teknis"
        props.subject = "SOC Lab technical documentation"
        props.author = "Hadi Nurhasan Darma"
        props.comments = "Generated locally from docs/TECHNICAL.md"

    @staticmethod
    def _plain(text: str) -> str:
        text = re.sub(r"!\[([^]]*)\]\([^)]+\)", r"\1", text)
        text = re.sub(r"\[([^]]+)\]\([^)]+\)", r"\1", text)
        text = text.replace("**", "").replace("__", "").replace("`", "")
        text = re.sub(r"(?<!\*)\*(?!\*)", "", text)
        return text.strip()

    def _inline(self, paragraph, text: str) -> None:
        token = re.compile(r"(\*\*[^*]+\*\*|\*[^*\n]+\*|`[^`]+`|\[[^]]+\]\([^)]+\))")
        cursor = 0
        for match in token.finditer(text):
            if match.start() > cursor:
                paragraph.add_run(text[cursor:match.start()])
            value = match.group(0)
            if value.startswith("**"):
                run = paragraph.add_run(value[2:-2])
                run.bold = True
            elif value.startswith("*") and value.endswith("*"):
                run = paragraph.add_run(value[1:-1])
                run.italic = True
            elif value.startswith("`"):
                run = paragraph.add_run(value[1:-1])
                run.font.name = "Consolas"
                run.font.size = self.api["Pt"](8.5)
                run.font.color.rgb = self.api["RGBColor"].from_string(self.BLUE)
            else:
                label_match = re.match(r"\[([^]]+)\]", value)
                if label_match is None:
                    fail(f"cannot parse Markdown link token: {value}")
                label = label_match.group(1)
                run = paragraph.add_run(label)
                run.underline = True
                run.font.color.rgb = self.api["RGBColor"].from_string(self.BLUE)
            cursor = match.end()
        if cursor < len(text):
            paragraph.add_run(text[cursor:])

    def _add_banner(self, text: str) -> None:
        table = self.document.add_table(rows=1, cols=1)
        table.alignment = self.api["WD_TABLE_ALIGNMENT"].CENTER
        cell = table.cell(0, 0)
        self._keep_row_together(table.rows[0])
        self._shade(cell, self.SILVER)
        self._borders(cell, self.SILVER)
        self._cell_margins(cell, 100, 100, 100, 100)
        p = cell.paragraphs[0]
        p.alignment = self.api["WD_ALIGN_PARAGRAPH"].CENTER
        run = p.add_run(self._plain(text))
        run.bold = True
        run.font.size = self.api["Pt"](9.5)

    def _add_callout(self, lines: list[str]) -> None:
        text = "\n".join(self._plain(line.lstrip("> ")) for line in lines)
        fill = self.AMBER if re.search(r"penting|jangan|gate|peringatan|privasi", text, re.I) else self.LIGHT_BLUE
        accent = "D97706" if fill == self.AMBER else "2563EB"
        table = self.document.add_table(rows=1, cols=1)
        table.alignment = self.api["WD_TABLE_ALIGNMENT"].CENTER
        cell = table.cell(0, 0)
        self._keep_row_together(table.rows[0])
        self._shade(cell, fill)
        self._borders(cell, "E5E7EB", left_color=accent)
        self._cell_margins(cell, 100, 150, 100, 140)
        p = cell.paragraphs[0]
        for index, line in enumerate(text.splitlines()):
            if index:
                p.add_run().add_break()
            self._inline(p, line)

    def _add_code(self, lines: list[str]) -> None:
        table = self.document.add_table(rows=1, cols=1)
        cell = table.cell(0, 0)
        self._keep_row_together(table.rows[0])
        self._shade(cell, self.ALT)
        self._borders(cell, "E5E7EB", left_color=self.BLUE)
        self._cell_margins(cell, 90, 130, 90, 130)
        p = cell.paragraphs[0]
        p.paragraph_format.space_after = self.api["Pt"](0)
        p.paragraph_format.line_spacing = 1.0
        run = p.add_run("\n".join(lines))
        run.font.name = "Consolas"
        run.font.size = self.api["Pt"](8)

    def _add_table(self, rows: list[list[str]], kind: str = "data") -> None:
        if not rows:
            return
        width = max(len(row) for row in rows)
        table = self.document.add_table(rows=len(rows), cols=width)
        table.alignment = self.api["WD_TABLE_ALIGNMENT"].CENTER
        table.autofit = True
        for table_row in table.rows:
            self._keep_row_together(table_row)
        self._repeat_header(table.rows[0])
        for r_idx, row in enumerate(rows):
            for c_idx in range(width):
                cell = table.cell(r_idx, c_idx)
                cell.vertical_alignment = self.api["WD_CELL_VERTICAL_ALIGNMENT"].CENTER
                self._cell_margins(cell)
                self._borders(cell)
                if r_idx == 0:
                    self._shade(cell, self.NAVY if kind == "data" else self.LABEL)
                elif kind == "control" and c_idx in (0, 2):
                    self._shade(cell, self.LABEL)
                elif r_idx % 2 == 0:
                    self._shade(cell, self.ALT)
                p = cell.paragraphs[0]
                self._inline(p, self._plain(row[c_idx] if c_idx < len(row) else ""))
                if r_idx == 0:
                    for run in p.runs:
                        run.bold = True
                        if kind == "data":
                            run.font.color.rgb = self.api["RGBColor"](255, 255, 255)
                elif kind == "control" and c_idx in (0, 2):
                    for run in p.runs:
                        run.bold = True
        self.document.add_paragraph().paragraph_format.space_after = self.api["Pt"](0)

    def _add_image(self, alt: str, relative: str) -> None:
        name = Path(relative).name
        image = self.diagrams.get(name)
        if image is None:
            fail(f"Markdown references unsupported diagram: {relative}")
            raise AssertionError("unreachable")
        self._picture(image, alt)

    def _picture(self, image: Path, caption_text: str) -> None:
        from PIL import Image

        with Image.open(image) as source:
            pixel_width, pixel_height = source.size
        if pixel_width <= 0 or pixel_height <= 0:
            fail(f"rendered diagram has invalid dimensions: {image}")
        aspect_ratio = pixel_width / pixel_height
        width_inches = min(MAX_IMAGE_WIDTH_INCHES, MAX_IMAGE_HEIGHT_INCHES * aspect_ratio)
        p = self.document.add_paragraph()
        p.alignment = self.api["WD_ALIGN_PARAGRAPH"].CENTER
        p.add_run().add_picture(str(image), width=self.api["Inches"](width_inches))
        caption = self.document.add_paragraph()
        caption.alignment = self.api["WD_ALIGN_PARAGRAPH"].CENTER
        caption.paragraph_format.space_after = self.api["Pt"](8)
        run = caption.add_run(caption_text)
        run.italic = True
        run.font.size = self.api["Pt"](8.5)
        run.font.color.rgb = self.api["RGBColor"].from_string(self.MUTED)

    def _add_paragraph(self, text: str, style: str | None = None) -> None:
        p = self.document.add_paragraph(style=style)
        self._inline(p, text)

    @staticmethod
    def _table_row(line: str) -> list[str]:
        return [value.strip() for value in line.strip().strip("|").split("|")]

    @staticmethod
    def _is_separator(line: str) -> bool:
        cells = Builder._table_row(line)
        return bool(cells) and all(re.fullmatch(r":?-{3,}:?", cell) for cell in cells)

    def render(self, markdown: str) -> None:
        lines = markdown.splitlines()
        i = 0
        first_title = True
        while i < len(lines):
            line = lines[i].rstrip()
            stripped = line.strip()
            if not stripped or stripped == "---":
                i += 1
                continue

            if first_title and stripped.startswith("# "):
                self._add_paragraph(stripped[2:].strip(), "Title")
                first_title = False
                i += 1
                continue
            if stripped.startswith("_") and stripped.endswith("_") and len(stripped) > 2:
                self._add_paragraph(stripped.strip("_"), "Subtitle")
                i += 1
                continue
            if stripped.startswith(">"):
                block = []
                while i < len(lines) and lines[i].lstrip().startswith(">"):
                    block.append(lines[i].strip())
                    i += 1
                banner_text = " ".join(self._plain(value.lstrip("> ")) for value in block)
                if banner_text.startswith("INTERNAL — SOC Lab"):
                    self._add_banner(banner_text)
                else:
                    self._add_callout(block)
                continue
            image_match = re.fullmatch(r"!\[([^]]+)\]\(([^)]+)\)", stripped)
            if image_match:
                self._add_image(image_match.group(1), image_match.group(2))
                i += 1
                continue
            if stripped.startswith("```"):
                i += 1
                block = []
                while i < len(lines) and not lines[i].strip().startswith("```"):
                    block.append(lines[i].rstrip())
                    i += 1
                if i >= len(lines):
                    fail("unterminated fenced code block in Markdown")
                self._add_code(block)
                i += 1
                continue
            if stripped.startswith("## "):
                heading = stripped[3:].strip()
                numbered = bool(re.match(r"\d+\.\s", heading))
                self._add_paragraph(heading, "Heading 1" if numbered else "Heading 2")
                self.in_toc = heading == "Daftar Isi"
                i += 1
                continue
            if stripped.startswith("### "):
                heading = stripped[4:].strip()
                paragraph = self.document.add_paragraph(style="Heading 2")
                if heading == "Endpoint Terverifikasi untuk Topologi Ini":
                    paragraph.paragraph_format.page_break_before = True
                self._inline(paragraph, heading)
                self.in_toc = False
                i += 1
                continue
            if stripped.startswith("#### "):
                self._add_paragraph(stripped[5:].strip(), "Heading 3")
                i += 1
                continue
            if stripped.startswith("|") and i + 1 < len(lines) and self._is_separator(lines[i + 1]):
                rows = [self._table_row(stripped)]
                i += 2
                while i < len(lines) and lines[i].strip().startswith("|"):
                    rows.append(self._table_row(lines[i]))
                    i += 1
                heading_text = rows[0][0].lower() if rows and rows[0] else ""
                kind = "control" if heading_text == "field" and len(rows[0]) == 4 else "data"
                self._add_table(rows, kind)
                continue
            list_match = re.match(r"^(\d+\.|[-*])\s+(.+)$", stripped)
            if list_match:
                style = "List Number" if list_match.group(1).endswith(".") else "List Bullet"
                self._add_paragraph(list_match.group(2), style)
                i += 1
                continue
            if self.in_toc:
                self._add_paragraph(stripped)
                i += 1
                continue

            paragraph_lines = [stripped]
            i += 1
            while i < len(lines):
                nxt = lines[i].strip()
                if not nxt or nxt == "---" or nxt.startswith(("#", ">", "```", "|", "![")):
                    break
                if re.match(r"^(\d+\.|[-*])\s+", nxt):
                    break
                paragraph_lines.append(nxt)
                i += 1
            self._add_paragraph(" ".join(paragraph_lines))

    def validate(self) -> None:
        headings = [p.text for p in self.document.paragraphs if p.style.name == "Heading 1"]
        heading_numbers = []
        for heading in headings:
            number_match = re.match(r"(\d+)\.", heading)
            if number_match is None:
                fail(f"Heading 1 does not start with a section number: {heading}")
            heading_numbers.append(int(number_match.group(1)))
        if len(headings) != 12 or heading_numbers != list(range(1, 13)):
            fail(f"generated document must contain exactly 12 numbered Heading 1 sections; found {headings}")
        inline_shapes = len(self.document.inline_shapes)
        if inline_shapes < len(REQUIRED_DIAGRAMS):
            fail(f"generated document embeds {inline_shapes} diagrams; expected {len(REQUIRED_DIAGRAMS)}")
        if len(self.document.tables) < 8:
            fail("generated document does not contain the expected native tables/callouts")

    def save_atomic(self, output: Path) -> None:
        output.parent.mkdir(parents=True, exist_ok=True)
        temp_path: Path | None = None
        try:
            with tempfile.NamedTemporaryFile(
                prefix=f".{output.stem}.", suffix=".docx", dir=output.parent, delete=False
            ) as handle:
                temp_path = Path(handle.name)
            self.document.save(temp_path)
            reopened = self.api["Document"](temp_path)
            if len(reopened.paragraphs) < 50 or len(reopened.inline_shapes) < len(REQUIRED_DIAGRAMS):
                fail("DOCX reopen validation found incomplete content")
            os.replace(temp_path, output)
            temp_path = None
        finally:
            if temp_path is not None:
                temp_path.unlink(missing_ok=True)


def sync_to_google_docs(output: Path, doc_id: str, token_path: Path) -> None:
    """Explicit remote publication path. Never reached during a default build."""
    try:
        import json
        from google.oauth2.credentials import Credentials
        from googleapiclient.discovery import build
        from googleapiclient.http import MediaFileUpload
    except ModuleNotFoundError:
        fail("Google client libraries are required only for --sync")
    if not token_path.exists():
        fail(f"Google credential file not found: {token_path}")
    token_data = json.loads(token_path.read_text(encoding="utf-8"))
    credentials = Credentials(
        token=token_data.get("token"),
        refresh_token=token_data.get("refresh_token"),
        token_uri=token_data.get("token_uri", "https://oauth2.googleapis.com/token"),
        client_id=token_data.get("client_id"),
        client_secret=token_data.get("client_secret"),
        scopes=token_data.get("scopes"),
    )
    drive = build("drive", "v3", credentials=credentials)
    media = MediaFileUpload(
        str(output),
        mimetype="application/vnd.openxmlformats-officedocument.wordprocessingml.document",
    )
    before = drive.files().get(fileId=doc_id, fields="id,name,mimeType").execute()
    if before.get("id") != doc_id or before.get("mimeType") != "application/vnd.google-apps.document":
        fail("Refusing sync: target is not the requested native Google Doc")
    drive.files().update(fileId=doc_id, media_body=media).execute()
    metadata = drive.files().get(fileId=doc_id, fields="id,modifiedTime").execute()
    if metadata.get("id") != doc_id or not metadata.get("modifiedTime"):
        fail("Google sync read-back returned a different document ID")
    print(f"Synced Google Doc ID: {doc_id}")


def main() -> int:
    args = parse_args()
    source = args.source.resolve()
    diagram_dir = args.diagram_dir.resolve()
    output = args.output.resolve()
    output.unlink(missing_ok=True)
    diagrams = check_inputs(source, diagram_dir)
    api = import_docx()
    try:
        markdown = source.read_text(encoding="utf-8")
    except OSError as exc:
        fail(f"cannot read source Markdown: {exc}")
        raise
    builder = Builder(api, source, diagrams)
    builder.render(markdown)
    builder.validate()
    builder.save_atomic(output)
    print(f"Built {output} from {source} with {len(REQUIRED_DIAGRAMS)} embedded diagrams")
    if args.sync:
        if not args.doc_id or not args.token_path:
            output.unlink(missing_ok=True)
            fail("--sync requires explicit --doc-id and --token-path")
        sync_to_google_docs(output, args.doc_id, args.token_path.resolve())
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except KeyboardInterrupt:
        fail("interrupted")
