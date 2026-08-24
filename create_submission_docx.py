from pathlib import Path

from docx import Document
from docx.enum.section import WD_SECTION
from docx.enum.table import WD_CELL_VERTICAL_ALIGNMENT, WD_TABLE_ALIGNMENT
from docx.enum.text import (
    WD_ALIGN_PARAGRAPH,
    WD_TAB_ALIGNMENT,
    WD_TAB_LEADER,
)
from docx.oxml import OxmlElement
from docx.oxml.ns import qn
from docx.shared import Inches, Pt, RGBColor


BASE_DIR = Path(__file__).resolve().parent
OUTPUT_PATH = BASE_DIR / "VulnRadar_Project_Submission.docx"

NAVY = "0B2545"
BLUE = "2E74B5"
DARK_BLUE = "1F4D78"
MUTED = "667085"
LIGHT_BLUE = "E8EEF5"
LIGHT_GRAY = "F2F4F7"
PALE = "F7F9FC"
WHITE = "FFFFFF"
BORDER = "CAD3DF"
GREEN = "1F6B4F"


def set_run_font(run, size=None, color=NAVY, bold=None, italic=None, name="Calibri"):
    run.font.name = name
    run._element.get_or_add_rPr().rFonts.set(qn("w:ascii"), name)
    run._element.get_or_add_rPr().rFonts.set(qn("w:hAnsi"), name)
    if size is not None:
        run.font.size = Pt(size)
    if color:
        run.font.color.rgb = RGBColor.from_string(color)
    if bold is not None:
        run.bold = bold
    if italic is not None:
        run.italic = italic


def set_cell_shading(cell, fill):
    tc_pr = cell._tc.get_or_add_tcPr()
    shading = tc_pr.find(qn("w:shd"))
    if shading is None:
        shading = OxmlElement("w:shd")
        tc_pr.append(shading)
    shading.set(qn("w:fill"), fill)


def set_cell_margins(cell, top=80, start=120, bottom=80, end=120):
    tc_pr = cell._tc.get_or_add_tcPr()
    tc_mar = tc_pr.first_child_found_in("w:tcMar")
    if tc_mar is None:
        tc_mar = OxmlElement("w:tcMar")
        tc_pr.append(tc_mar)
    for side, value in (("top", top), ("start", start), ("bottom", bottom), ("end", end)):
        node = tc_mar.find(qn(f"w:{side}"))
        if node is None:
            node = OxmlElement(f"w:{side}")
            tc_mar.append(node)
        node.set(qn("w:w"), str(value))
        node.set(qn("w:type"), "dxa")


def set_cell_width(cell, width_dxa):
    tc_pr = cell._tc.get_or_add_tcPr()
    tc_w = tc_pr.find(qn("w:tcW"))
    if tc_w is None:
        tc_w = OxmlElement("w:tcW")
        tc_pr.append(tc_w)
    tc_w.set(qn("w:w"), str(width_dxa))
    tc_w.set(qn("w:type"), "dxa")


def set_table_geometry(table, widths, indent=120):
    table.autofit = False
    table.alignment = WD_TABLE_ALIGNMENT.LEFT
    tbl_pr = table._tbl.tblPr
    tbl_w = tbl_pr.find(qn("w:tblW"))
    if tbl_w is None:
        tbl_w = OxmlElement("w:tblW")
        tbl_pr.append(tbl_w)
    tbl_w.set(qn("w:w"), str(sum(widths)))
    tbl_w.set(qn("w:type"), "dxa")

    tbl_ind = tbl_pr.find(qn("w:tblInd"))
    if tbl_ind is None:
        tbl_ind = OxmlElement("w:tblInd")
        tbl_pr.append(tbl_ind)
    tbl_ind.set(qn("w:w"), str(indent))
    tbl_ind.set(qn("w:type"), "dxa")

    tbl_layout = tbl_pr.find(qn("w:tblLayout"))
    if tbl_layout is None:
        tbl_layout = OxmlElement("w:tblLayout")
        tbl_pr.append(tbl_layout)
    tbl_layout.set(qn("w:type"), "fixed")

    grid = table._tbl.tblGrid
    for child in list(grid):
        grid.remove(child)
    for width in widths:
        col = OxmlElement("w:gridCol")
        col.set(qn("w:w"), str(width))
        grid.append(col)

    for row in table.rows:
        for index, cell in enumerate(row.cells):
            set_cell_width(cell, widths[index])
            set_cell_margins(cell)
            cell.vertical_alignment = WD_CELL_VERTICAL_ALIGNMENT.CENTER


def set_repeat_table_header(row):
    tr_pr = row._tr.get_or_add_trPr()
    tbl_header = OxmlElement("w:tblHeader")
    tbl_header.set(qn("w:val"), "true")
    tr_pr.append(tbl_header)


def style_table(table, header=True):
    for row_index, row in enumerate(table.rows):
        for cell in row.cells:
            if header and row_index == 0:
                set_cell_shading(cell, BLUE)
            elif row_index % 2 == 0:
                set_cell_shading(cell, PALE)
            for paragraph in cell.paragraphs:
                paragraph.paragraph_format.space_before = Pt(0)
                paragraph.paragraph_format.space_after = Pt(3)
                paragraph.paragraph_format.line_spacing = 1.05
                for run in paragraph.runs:
                    set_run_font(
                        run,
                        size=9.5,
                        color=WHITE if header and row_index == 0 else NAVY,
                        bold=True if header and row_index == 0 else None,
                    )
    if header:
        set_repeat_table_header(table.rows[0])


def add_hyperlink(paragraph, text, url):
    part = paragraph.part
    rel_id = part.relate_to(
        url,
        "http://schemas.openxmlformats.org/officeDocument/2006/relationships/hyperlink",
        is_external=True,
    )
    hyperlink = OxmlElement("w:hyperlink")
    hyperlink.set(qn("r:id"), rel_id)
    run = OxmlElement("w:r")
    r_pr = OxmlElement("w:rPr")
    color = OxmlElement("w:color")
    color.set(qn("w:val"), BLUE)
    underline = OxmlElement("w:u")
    underline.set(qn("w:val"), "single")
    r_pr.append(color)
    r_pr.append(underline)
    run.append(r_pr)
    text_node = OxmlElement("w:t")
    text_node.text = text
    run.append(text_node)
    hyperlink.append(run)
    paragraph._p.append(hyperlink)


def add_page_field(paragraph):
    paragraph.add_run("Page ")
    run = paragraph.add_run()
    begin = OxmlElement("w:fldChar")
    begin.set(qn("w:fldCharType"), "begin")
    instruction = OxmlElement("w:instrText")
    instruction.set(qn("xml:space"), "preserve")
    instruction.text = " PAGE "
    end = OxmlElement("w:fldChar")
    end.set(qn("w:fldCharType"), "end")
    run._r.extend([begin, instruction, end])


def add_body(doc, text, bold_lead=None):
    paragraph = doc.add_paragraph(style="Normal")
    if bold_lead and text.startswith(bold_lead):
        lead = paragraph.add_run(bold_lead)
        set_run_font(lead, bold=True)
        body = paragraph.add_run(text[len(bold_lead):])
        set_run_font(body)
    else:
        run = paragraph.add_run(text)
        set_run_font(run)
    return paragraph


def add_bullet(doc, text, level=0):
    paragraph = doc.add_paragraph(style="List Bullet" if level == 0 else "List Bullet 2")
    paragraph.paragraph_format.left_indent = Inches(0.5 if level == 0 else 0.75)
    paragraph.paragraph_format.first_line_indent = Inches(-0.25)
    paragraph.paragraph_format.space_after = Pt(8)
    paragraph.paragraph_format.line_spacing = 1.167
    run = paragraph.add_run(text)
    set_run_font(run)
    return paragraph


def add_number(doc, text):
    paragraph = doc.add_paragraph(style="List Number")
    paragraph.paragraph_format.left_indent = Inches(0.5)
    paragraph.paragraph_format.first_line_indent = Inches(-0.25)
    paragraph.paragraph_format.space_after = Pt(8)
    paragraph.paragraph_format.line_spacing = 1.167
    run = paragraph.add_run(text)
    set_run_font(run)
    return paragraph


def add_code_block(doc, lines):
    for line in lines:
        paragraph = doc.add_paragraph()
        paragraph.paragraph_format.left_indent = Inches(0.22)
        paragraph.paragraph_format.right_indent = Inches(0.22)
        paragraph.paragraph_format.space_before = Pt(0)
        paragraph.paragraph_format.space_after = Pt(0)
        paragraph.paragraph_format.line_spacing = 1.0
        p_pr = paragraph._p.get_or_add_pPr()
        shading = OxmlElement("w:shd")
        shading.set(qn("w:fill"), LIGHT_GRAY)
        p_pr.append(shading)
        run = paragraph.add_run(line if line else " ")
        set_run_font(run, size=9, color=NAVY, name="Courier New")


def add_callout(doc, label, text, fill=LIGHT_BLUE):
    paragraph = doc.add_paragraph()
    paragraph.paragraph_format.left_indent = Inches(0.08)
    paragraph.paragraph_format.right_indent = Inches(0.08)
    paragraph.paragraph_format.space_before = Pt(4)
    paragraph.paragraph_format.space_after = Pt(10)
    paragraph.paragraph_format.line_spacing = 1.1
    p_pr = paragraph._p.get_or_add_pPr()
    shading = OxmlElement("w:shd")
    shading.set(qn("w:fill"), fill)
    p_pr.append(shading)
    borders = OxmlElement("w:pBdr")
    left = OxmlElement("w:left")
    left.set(qn("w:val"), "single")
    left.set(qn("w:sz"), "18")
    left.set(qn("w:space"), "6")
    left.set(qn("w:color"), BLUE)
    borders.append(left)
    p_pr.append(borders)
    label_run = paragraph.add_run(f"{label}: ")
    set_run_font(label_run, size=10.5, color=DARK_BLUE, bold=True)
    text_run = paragraph.add_run(text)
    set_run_font(text_run, size=10.5, color=NAVY)


def configure_document(doc):
    section = doc.sections[0]
    section.page_width = Inches(8.5)
    section.page_height = Inches(11)
    section.top_margin = Inches(1)
    section.bottom_margin = Inches(1)
    section.left_margin = Inches(1)
    section.right_margin = Inches(1)
    section.header_distance = Inches(0.492)
    section.footer_distance = Inches(0.492)
    section.different_first_page_header_footer = True

    normal = doc.styles["Normal"]
    normal.font.name = "Calibri"
    normal._element.rPr.rFonts.set(qn("w:ascii"), "Calibri")
    normal._element.rPr.rFonts.set(qn("w:hAnsi"), "Calibri")
    normal.font.size = Pt(11)
    normal.font.color.rgb = RGBColor.from_string(NAVY)
    normal.paragraph_format.space_before = Pt(0)
    normal.paragraph_format.space_after = Pt(6)
    normal.paragraph_format.line_spacing = 1.1

    for style_name, size, color, before, after in (
        ("Heading 1", 16, BLUE, 16, 8),
        ("Heading 2", 13, BLUE, 12, 6),
        ("Heading 3", 12, DARK_BLUE, 8, 4),
    ):
        style = doc.styles[style_name]
        style.font.name = "Calibri"
        style._element.rPr.rFonts.set(qn("w:ascii"), "Calibri")
        style._element.rPr.rFonts.set(qn("w:hAnsi"), "Calibri")
        style.font.size = Pt(size)
        style.font.bold = True
        style.font.color.rgb = RGBColor.from_string(color)
        style.paragraph_format.space_before = Pt(before)
        style.paragraph_format.space_after = Pt(after)
        style.paragraph_format.keep_with_next = True

    for style_name in ("List Bullet", "List Bullet 2", "List Number"):
        style = doc.styles[style_name]
        style.font.name = "Calibri"
        style._element.rPr.rFonts.set(qn("w:ascii"), "Calibri")
        style._element.rPr.rFonts.set(qn("w:hAnsi"), "Calibri")
        style.font.size = Pt(11)
        style.font.color.rgb = RGBColor.from_string(NAVY)

    header = section.header
    header_paragraph = header.paragraphs[0]
    header_paragraph.paragraph_format.tab_stops.add_tab_stop(
        Inches(6.5), WD_TAB_ALIGNMENT.RIGHT, WD_TAB_LEADER.SPACES
    )
    run = header_paragraph.add_run("VULNRADAR")
    set_run_font(run, size=9, color=MUTED, bold=True)
    header_paragraph.add_run("\t")
    run = header_paragraph.add_run("PROJECT SUBMISSION")
    set_run_font(run, size=9, color=MUTED)

    footer = section.footer
    paragraph = footer.paragraphs[0]
    paragraph.alignment = WD_ALIGN_PARAGRAPH.RIGHT
    add_page_field(paragraph)
    for run in paragraph.runs:
        set_run_font(run, size=9, color=MUTED)


def add_cover(doc):
    spacer = doc.add_paragraph()
    spacer.paragraph_format.space_after = Pt(102)

    kicker = doc.add_paragraph()
    kicker.alignment = WD_ALIGN_PARAGRAPH.CENTER
    kicker.paragraph_format.space_after = Pt(16)
    run = kicker.add_run("CYBER THREAT INTELLIGENCE · PROJECT SUBMISSION")
    set_run_font(run, size=10, color=BLUE, bold=True)

    title = doc.add_paragraph()
    title.alignment = WD_ALIGN_PARAGRAPH.CENTER
    title.paragraph_format.space_after = Pt(8)
    run = title.add_run("VulnRadar")
    set_run_font(run, size=32, color=NAVY, bold=True)

    subtitle = doc.add_paragraph()
    subtitle.alignment = WD_ALIGN_PARAGRAPH.CENTER
    subtitle.paragraph_format.space_after = Pt(8)
    run = subtitle.add_run("A Metadata-Aware, Hybrid-Routed ReAct RAG Pipeline")
    set_run_font(run, size=15, color=DARK_BLUE)

    description = doc.add_paragraph()
    description.alignment = WD_ALIGN_PARAGRAPH.CENTER
    description.paragraph_format.left_indent = Inches(0.55)
    description.paragraph_format.right_indent = Inches(0.55)
    description.paragraph_format.space_after = Pt(34)
    run = description.add_run(
        "Local CISA Known Exploited Vulnerabilities intelligence for penetration testers"
    )
    set_run_font(run, size=11.5, color=MUTED, italic=True)

    rule = doc.add_paragraph()
    rule.paragraph_format.space_after = Pt(28)
    p_pr = rule._p.get_or_add_pPr()
    borders = OxmlElement("w:pBdr")
    bottom = OxmlElement("w:bottom")
    bottom.set(qn("w:val"), "single")
    bottom.set(qn("w:sz"), "14")
    bottom.set(qn("w:space"), "1")
    bottom.set(qn("w:color"), BLUE)
    borders.append(bottom)
    p_pr.append(borders)

    for label, value in (
        ("Prepared by", "Penetration Testing AI Systems Engineering"),
        ("Delivery format", "Local command-line application"),
        ("Knowledge source", "CISA Known Exploited Vulnerabilities Catalog"),
        ("Submission date", "August 23, 2026"),
    ):
        paragraph = doc.add_paragraph()
        paragraph.alignment = WD_ALIGN_PARAGRAPH.CENTER
        paragraph.paragraph_format.space_after = Pt(3)
        label_run = paragraph.add_run(f"{label}: ")
        set_run_font(label_run, size=10.5, color=MUTED, bold=True)
        value_run = paragraph.add_run(value)
        set_run_font(value_run, size=10.5, color=NAVY)

    doc.add_page_break()


def build_document():
    doc = Document()
    configure_document(doc)
    add_cover(doc)

    doc.add_heading("1. Executive Summary", level=1)
    add_body(
        doc,
        "VulnRadar is a local, closed-domain cyber threat intelligence application that helps penetration testers determine whether a discovered CVE, vendor, or software product appears in a local snapshot of the CISA Known Exploited Vulnerabilities (KEV) catalog. It combines deterministic identifier resolution, dense semantic retrieval, and a tool-audited ReAct agent running through Ollama."
    )
    add_body(
        doc,
        "The application was designed to keep potentially sensitive assessment queries on the analyst workstation and to answer only from retrieved CISA evidence. Unsupported and unrelated requests receive one canonical response: “Sorry, I do not have that info.”"
    )
    add_callout(
        doc,
        "Verified result",
        "The latest local regression run passed all 15 golden-set cases. This is a scoped regression result, not a universal claim of perfect production accuracy.",
    )

    doc.add_heading("Application Profile", level=2)
    table = doc.add_table(rows=1, cols=2)
    table.rows[0].cells[0].text = "Field"
    table.rows[0].cells[1].text = "Submission information"
    for label, value in (
        ("Application", "VulnRadar"),
        ("Domain", "Cyber threat intelligence and penetration testing support"),
        ("Interface", "Local command-line interface"),
        ("Architecture", "Metadata-aware, hybrid-routed ReAct RAG pipeline"),
        ("Knowledge source", "CISA Known Exploited Vulnerabilities catalog"),
        ("Local models", "Llama 3 via Ollama; BAAI/bge-small-en-v1.5 embeddings"),
        ("Vector store", "Persistent local ChromaDB collection"),
    ):
        cells = table.add_row().cells
        cells[0].text = label
        cells[1].text = value
    set_table_geometry(table, [2700, 6660])
    style_table(table)

    doc.add_heading("2. Problem Statement and Use Case", level=1)
    add_body(
        doc,
        "During reconnaissance, penetration testers often collect incomplete or inconsistently formatted vulnerability indicators: a trailing CVE number, a product family, a vendor name, or a short scanner description. Searching a structured threat feed manually interrupts the workflow and increases the chance of overlooking a known-exploited entry."
    )
    add_body(doc, "VulnRadar addresses this problem by converting loose analyst input into a grounded catalog lookup. Its primary objectives are:")
    for item in (
        "Resolve exact and partial CVE identifiers without fuzzy numeric matching.",
        "Support vendor and product discovery through semantic search.",
        "Keep assessment prompts and model inference on the local machine.",
        "Refuse answers that cannot be supported by the installed CISA KEV snapshot.",
        "Provide repeatable regression evidence for routing and grounding behavior.",
    ):
        add_bullet(doc, item)

    doc.add_heading("Scope Boundary", level=2)
    add_body(doc, "VulnRadar is not a complete CVE database, a vulnerability scanner, a live feed synchronizer, or a general-purpose cybersecurity assistant. Its coverage is limited to the installed CISA KEV snapshot.")

    doc.add_page_break()
    doc.add_heading("3. Architecture and Data Flow", level=1)
    add_body(
        doc,
        "The solution combines retrieval-augmented generation with a ReAct tool loop. Retrieval supplies explicit non-parametric evidence, while the agent selects an action and turns tool observations into an analyst-facing response."
    )
    add_code_block(
        doc,
        [
            "OFFLINE INDEX BUILD",
            "CISA KEV JSON -> validation -> one Document per CVE",
            "              -> local BGE embeddings -> persistent ChromaDB",
            "",
            "QUERY TIME",
            "Analyst query -> ReAct tool selection -> route validation",
            "       | exact/partial CVE -> deterministic catalog lookup",
            "       | vendor/product   -> top-4 semantic retrieval",
            "       | unsupported      -> canonical refusal",
            "       -> verified evidence -> local Llama 3 -> final response",
        ],
    )

    doc.add_heading("Technology Stack", level=2)
    table = doc.add_table(rows=1, cols=3)
    for idx, value in enumerate(("Layer", "Technology", "Role")):
        table.rows[0].cells[idx].text = value
    rows = (
        ("Orchestration", "LlamaIndex ReActAgent", "Tool selection and asynchronous agent workflow"),
        ("Generation", "Ollama / Llama 3", "Local evidence summarization"),
        ("Embedding", "BAAI/bge-small-en-v1.5", "Local 384-dimensional query and document vectors"),
        ("Storage", "ChromaDB", "Persistent semantic index and metadata"),
        ("Corpus", "CISA KEV JSON", "Authoritative project knowledge source"),
        ("Evaluation", "Python / CSV", "Sequential golden-set regression harness"),
    )
    for row in rows:
        cells = table.add_row().cells
        for idx, value in enumerate(row):
            cells[idx].text = value
    set_table_geometry(table, [1800, 2800, 4760])
    style_table(table)

    doc.add_heading("4. Corpus and Ingestion", level=1)
    add_body(
        doc,
        "The local source file, known_exploited_vulnerabilities.json, currently contains 1,674 valid records. Each record is transformed into a single structured document containing the CVE identifier, vendor, product, vulnerability name, and short description. One-record-per-document boundaries preserve meaning without arbitrary text splitting."
    )
    add_code_block(
        doc,
        [
            "IDENTIFIER: <cveID> | Vendor: <vendorProject> | Product: <product> |",
            "Vulnerability: <vulnerabilityName> | Description: <shortDescription>",
        ],
    )
    add_body(
        doc,
        "build_index.py is the only ingestion path. It replaces the generated cisa_db directory before embedding the complete feed, preventing stale HNSW files and duplicate records. Runtime imports load the existing vector store and never append data."
    )
    add_callout(
        doc,
        "Freshness",
        "A less-than-24-hour freshness objective requires the operator to download a current CISA feed and rebuild the index within that period. VulnRadar does not automatically synchronize or verify the age of the feed.",
        fill=LIGHT_GRAY,
    )

    doc.add_page_break()
    doc.add_heading("5. Hybrid Retrieval Strategy", level=1)
    doc.add_heading("Deterministic CVE Resolution", level=2)
    add_body(
        doc,
        "CVE identifiers are structural tokens, not semantic concepts. VulnRadar therefore normalizes exact or partial identifiers and resolves them against an in-memory dictionary built from the source JSON. This avoids the false numeric neighbors produced by vector-only retrieval."
    )
    for item in (
        "Canonical identifier: CVE-2021-44228",
        "Underscore form: CVE_2021_44228",
        "Missing prefix: 2021-44228",
        "Unique trailing identifier: 44228",
        "Identifier embedded in a sentence: Check asset 44228",
    ):
        add_bullet(doc, item)
    add_body(doc, "Unknown identifiers fail closed. Ambiguous trailing identifiers return possible matches rather than selecting one arbitrarily.")

    doc.add_heading("Semantic Vendor and Product Retrieval", level=2)
    add_body(
        doc,
        "Queries without a CVE use the four closest Chroma records. The top result must meet the calibrated similarity threshold of 0.45. This relevance gate prevents unrelated inputs from receiving whichever vector happens to be mathematically closest."
    )
    add_body(
        doc,
        "The runtime also preserves the analyst's original query. This prevents a small local model from degrading retrieval when it shortens a tool argument—for example, changing “any connect windows” to “connect windows.”"
    )

    doc.add_heading("6. Agent and Grounding Controls", level=1)
    add_body(doc, "The ReAct agent can invoke only two domain tools:")
    table = doc.add_table(rows=1, cols=2)
    table.rows[0].cells[0].text = "Tool"
    table.rows[0].cells[1].text = "Responsibility"
    for tool, role in (
        ("lookup_cisa_vulnerability", "Search CVEs, partial identifiers, vendors, products, and vulnerability concepts."),
        ("signal_out_of_scope_query", "Reject requests outside the CISA KEV domain."),
    ):
        cells = table.add_row().cells
        cells[0].text = tool
        cells[1].text = role
    set_table_geometry(table, [3400, 5960])
    style_table(table)

    add_body(doc, "Prompt instructions are reinforced with runtime postconditions:")
    for item in (
        "Responses without a completed tool call are rejected and retried.",
        "Low-relevance semantic matches are converted to unsupported results.",
        "Out-of-scope routes are validated against semantic relevance to recover incorrectly rejected security queries.",
        "No-evidence results are normalized to the canonical refusal.",
        "A model that rejects valid evidence is retried; verified tool evidence remains available as a grounded fallback.",
        "Empty outputs and exceptions are recorded rather than silently counted as successes.",
    ):
        add_bullet(doc, item)

    doc.add_page_break()
    doc.add_heading("7. Development Iterations", level=1)
    iterations = (
        (
            "Iteration 1 — Unstructured JSON ingestion",
            "A generic file-reading approach treated JSON structure like prose, introduced unnecessary parsing overhead, and produced weak document boundaries.",
            "Parse structured feeds using their native schema.",
        ),
        (
            "Iteration 2 — Partial-corpus indexing",
            "Indexing only the first 300 records reduced resource use but excluded important entries located later in the feed, including Log4Shell.",
            "Corpus truncation silently changes system coverage and invalidates closed-domain refusals.",
        ),
        (
            "Iteration 3 — Vector-only retrieval",
            "Loose numeric identifiers such as 44228 retrieved unrelated CVEs because vector proximity does not provide exact identifier semantics.",
            "Structured identifiers require deterministic parsing and lookup.",
        ),
        (
            "Iteration 4 — Hybrid ReAct pipeline",
            "Exact extraction, semantic product search, and ReAct tools improved routing. Evaluation then revealed duplicate import-time ingestion, permissive grading, ungrounded answers, tool-argument rewriting, and low-score false positives.",
            "Agents require code-level grounding checks, explicit index lifecycle management, and strict evaluation.",
        ),
    )
    for title, failure, lesson in iterations:
        doc.add_heading(title, level=2)
        add_body(doc, f"Observed failure: {failure}", bold_lead="Observed failure:")
        add_body(doc, f"Engineering lesson: {lesson}", bold_lead="Engineering lesson:")

    doc.add_heading("8. Evaluation", level=1)
    add_body(
        doc,
        "The automated harness runs 15 sequential golden-set cases and writes row-level outputs to vulnradar_eval_report.csv. Known cases must contain the expected product or vendor and must not be refusals. Unsupported cases must exactly match the canonical refusal. Exceptions and empty outputs are recorded as ERROR."
    )
    table = doc.add_table(rows=1, cols=3)
    for idx, value in enumerate(("Category", "Cases", "Acceptance rule")):
        table.rows[0].cells[idx].text = value
    for row in (
        ("Exact CVE", "3", "Expected product/vendor present"),
        ("Partial CVE", "2", "Partial ID resolved; expected term present"),
        ("Semantic product/vendor", "5", "Expected product/vendor present"),
        ("Out-of-scope", "4", "Exact canonical refusal"),
        ("Unsupported CVE", "1", "Exact canonical refusal"),
    ):
        cells = table.add_row().cells
        for idx, value in enumerate(row):
            cells[idx].text = value
    set_table_geometry(table, [2500, 1100, 5760])
    style_table(table)

    doc.add_heading("Verified Results", level=2)
    result_table = doc.add_table(rows=1, cols=2)
    result_table.rows[0].cells[0].text = "Measurement"
    result_table.rows[0].cells[1].text = "Verified result"
    for label, result in (
        ("Tests passed", "15 / 15"),
        ("Binary retrieval-relevance score", "100%"),
        ("Binary grounded-response score", "100%"),
        ("Indexed records", "1,674"),
        ("Duplicate records for tested CVEs", "0"),
    ):
        cells = result_table.add_row().cells
        cells[0].text = label
        cells[1].text = result
    set_table_geometry(result_table, [6000, 3360])
    style_table(result_table)
    add_callout(
        doc,
        "Interpretation",
        "These are binary regression acceptance scores for the defined examples. They are not statistically validated estimates of production retrieval precision or LLM faithfulness.",
        fill=LIGHT_GRAY,
    )

    doc.add_page_break()
    doc.add_heading("9. Privacy, Limitations, and Future Work", level=1)
    doc.add_heading("Privacy and Local Execution", level=2)
    add_body(
        doc,
        "The application uses a local JSON source, locally cached embedding weights, local ChromaDB persistence, and local Ollama inference. No hosted LLM client is configured. Hugging Face offline flags prevent runtime fallback downloads."
    )
    add_body(
        doc,
        "Local persistence is not encryption. Protecting cisa_db, terminal history, logs, and the assessment workstation remains an operating-system and deployment responsibility."
    )

    doc.add_heading("Current Limitations", level=2)
    for item in (
        "Coverage is limited to the installed CISA KEV snapshot.",
        "The sequential tool-audit state is not safe for concurrent requests.",
        "The 0.45 relevance threshold is specific to the current corpus and embedding model.",
        "Generated summaries may vary slightly between Ollama runs.",
        "The 15-case evaluation set is too small to establish broad production performance.",
    ):
        add_bullet(doc, item)

    doc.add_heading("Recommended Future Work", level=2)
    for item in (
        "Expand evaluation coverage with ambiguous IDs, paraphrases, more vendors, and adversarial near-matches.",
        "Measure retrieval quality using labeled relevant-document identifiers.",
        "Add evidence citations or CVE source IDs to generated statements.",
        "Replace module-level audit state before enabling concurrency.",
        "Validate catalog timestamps and warn when the feed is stale.",
        "Evaluate stronger local instruction-following models under the same guardrails.",
    ):
        add_bullet(doc, item)

    doc.add_heading("10. Reproduction and Submission Files", level=1)
    add_code_block(
        doc,
        [
            "uv venv --python 3.12",
            "source .venv/bin/activate",
            "uv pip install -r requirements.txt",
            "ollama pull llama3",
            ".venv/bin/python build_index.py",
            ".venv/bin/python inspect_db.py",
            ".venv/bin/python react_agent.py",
            ".venv/bin/python run_evals.py",
        ],
    )
    add_body(doc, "Key submission files:")
    for item in (
        "react_agent.py — tools, routing, grounding audit, and interactive runtime",
        "build_index.py — explicit clean index builder",
        "run_evals.py — strict 15-case regression harness",
        "inspect_db.py — local database integrity inspection",
        "vulnradar_eval_report.csv — latest row-level evaluation evidence",
        "README.md and PROJECT_REPORT.md — operational and technical documentation",
    ):
        add_bullet(doc, item)

    doc.add_heading("References", level=1)
    references = (
        ("CISA — Known Exploited Vulnerabilities Catalog", "https://www.cisa.gov/known-exploited-vulnerabilities-catalog"),
        ("Lewis et al. — Retrieval-Augmented Generation for Knowledge-Intensive NLP Tasks", "https://arxiv.org/abs/2005.11401"),
        ("Yao et al. — ReAct: Synergizing Reasoning and Acting in Language Models", "https://arxiv.org/abs/2210.03629"),
        ("BAAI — BGE English embedding model information", "https://huggingface.co/BAAI/bge-small-en"),
    )
    for number, (label, url) in enumerate(references, start=1):
        paragraph = doc.add_paragraph()
        paragraph.paragraph_format.left_indent = Inches(0.25)
        paragraph.paragraph_format.first_line_indent = Inches(-0.25)
        paragraph.paragraph_format.space_after = Pt(6)
        run = paragraph.add_run(f"{number}. ")
        set_run_font(run)
        add_hyperlink(paragraph, label, url)

    doc.core_properties.title = "VulnRadar Project Submission"
    doc.core_properties.subject = "Local Hybrid-Routed ReAct RAG Project Report"
    doc.core_properties.author = "Penetration Testing AI Systems Engineering"
    doc.core_properties.keywords = "VulnRadar, RAG, ReAct, CISA KEV, cybersecurity"
    doc.save(OUTPUT_PATH)
    return OUTPUT_PATH


if __name__ == "__main__":
    print(build_document())
