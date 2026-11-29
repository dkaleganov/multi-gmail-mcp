#!/usr/bin/env python3
"""Renderer release gates (PLAN-v4 section 14) against the REAL Chrome on this host.

Synthetic fixtures only; the only network target is a local 127.0.0.1 listener this tool
starts; local-file canaries live in this run's own output folder. Every negative result is
paired with a positive control showing the fixture does leak/execute when the layer under
test is removed. PDFs are inspected independently of Chrome with macOS PDFKit (osascript).

    GMAIL_MCP_RUNTIME_DIR=<runtime root> python tools/render_gates.py --out <evidence dir> [--write-record]

--write-record writes the gate record for this exact Chrome binary + render recipe ONLY
if every gate passed; readiness() requires it (plus measured budgets) before PDF output is
enabled. Re-run whenever Chrome changes.
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import html as _html
import http.server
import json
import math
import os
import pathlib
import platform
import re
import signal
import struct
import subprocess
import sys
import threading
import time
import zlib

REPO = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO))

import config  # noqa: E402
import htmlview  # noqa: E402
import locks  # noqa: E402
import renderer  # noqa: E402
import runtime  # noqa: E402

# PDFKit, through osascript (JavaScript for Automation). argv[0]: the PDF; argv[1] (optional): a
# JSON object {"bands": <points>, "rasters": [{"page", "x", "y", "w", "h", "dpi", "file"}]}. With
# "bands", every page reports the text lines (with their bounds, in PDF points from the bottom
# left) inside its top and bottom bands of that height and between them. Each raster draws one
# region of a page into an RGBA PNG at that resolution.
PDFINFO_JS = r"""
ObjC.import('PDFKit');
ObjC.import('AppKit');
function lines(page, rect) {
  const out = [];
  const sel = page.selectionForRect(rect);
  if (!sel || sel.isNil()) return out;
  const ls = sel.selectionsByLine;
  for (let i = 0; i < ls.count; i++) {
    const l = ls.objectAtIndex(i);
    const b = l.boundsForPage(page);
    out.push({text: ObjC.unwrap(l.string) || "", x: b.origin.x, y: b.origin.y, w: b.size.width, h: b.size.height});
  }
  return out;
}
function raster(doc, r) {
  const page = doc.pageAtIndex(r.page);
  const s = r.dpi / 72;
  const pw = Math.max(1, Math.round(r.w * s)), ph = Math.max(1, Math.round(r.h * s));
  const rep = $.NSBitmapImageRep.alloc.initWithBitmapDataPlanesPixelsWidePixelsHighBitsPerSampleSamplesPerPixelHasAlphaIsPlanarColorSpaceNameBytesPerRowBitsPerPixel(
    null, pw, ph, 8, 4, true, false, $.NSDeviceRGBColorSpace, 0, 0);
  const ctx = $.NSGraphicsContext.graphicsContextWithBitmapImageRep(rep);
  $.NSGraphicsContext.saveGraphicsState;
  $.NSGraphicsContext.setCurrentContext(ctx);
  $.NSColor.whiteColor.setFill;
  $.NSRectFill($.NSMakeRect(0, 0, pw, ph));
  const t = $.NSAffineTransform.transform;
  t.scaleBy(s);
  t.translateXByYBy(-r.x, -r.y);
  t.concat;
  page.drawWithBoxToContext(0, ctx.CGContext);
  ctx.flushGraphics;
  $.NSGraphicsContext.restoreGraphicsState;
  const png = rep.representationUsingTypeProperties(4, $());
  png.writeToFileAtomically(r.file, true);
  return {file: r.file, w: pw, h: ph};
}
function run(argv) {
  const doc = $.PDFDocument.alloc.initWithURL($.NSURL.fileURLWithPath(argv[0]));
  if (!doc || doc.isNil()) return JSON.stringify({ok: false});
  const opts = argv.length > 1 ? JSON.parse(argv[1]) : {};
  const pages = [], bands = [], sizes = [];
  for (let i = 0; i < doc.pageCount; i++) {
    const page = doc.pageAtIndex(i);
    pages.push(ObjC.unwrap(page.string) || "");
    const box = page.boundsForBox(0);
    sizes.push([box.size.width, box.size.height]);
    if (opts.bands) {
      const W = box.size.width, H = box.size.height, B = opts.bands;
      bands.push({top: lines(page, $.NSMakeRect(0, H - B, W, B)), bottom: lines(page, $.NSMakeRect(0, 0, W, B)),
                  middle: lines(page, $.NSMakeRect(0, B, W, H - 2 * B))});
    }
  }
  const wanted = (opts.rasters || []).slice();
  if (opts.band_rasters) {
    const br = opts.band_rasters;
    for (let i = 0; i < doc.pageCount; i++) {
      const W = sizes[i][0], H = sizes[i][1], B = br.band;
      wanted.push({page: i, x: 0, y: H - B, w: W, h: B, dpi: br.dpi, file: br.dir + '/' + br.prefix + '-p' + (i + 1) + '-top.png', band: 'top'});
      wanted.push({page: i, x: 0, y: 0, w: W, h: B, dpi: br.dpi, file: br.dir + '/' + br.prefix + '-p' + (i + 1) + '-bottom.png', band: 'bottom'});
    }
  }
  const rasters = wanted.map(r => Object.assign(raster(doc, r), {page: r.page, band: r.band || null}));
  const attrs = doc.documentAttributes;
  const title = attrs.isNil() ? null : ObjC.unwrap(attrs.objectForKey('Title'));
  return JSON.stringify({ok: true, pages: Number(doc.pageCount), text: pages, title: title, sizes: sizes,
                         bands: opts.bands ? bands : null, rasters: rasters});
}
"""


# --- helpers ------------------------------------------------------------------------------------
def sha(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


class Listener:
    """127.0.0.1 HTTP listener that counts connections (the only network target)."""

    def __init__(self):
        self.hits: list[str] = []
        self.paths: list[str] = []
        outer = self

        class H(http.server.BaseHTTPRequestHandler):
            def handle(self):
                outer.hits.append("conn")
                try:
                    super().handle()
                except Exception:
                    pass

            def do_GET(self):
                outer.paths.append(self.path[:80])
                self.send_response(200)
                self.send_header("Content-Type", "text/plain")
                self.end_headers()
                self.wfile.write(b"LISTENER_BODY")

            def log_message(self, *a):
                pass

            def log_error(self, *a):
                pass

        self.srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), H)
        self.port = self.srv.server_address[1]
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()
        # "localhost" resolves to ::1 first on macOS: listen on the IPv6 loopback too (same
        # port, loopback only) so the positive control does not depend on fallback timing.
        self.v6 = None
        try:
            import socket

            class V6(http.server.ThreadingHTTPServer):
                address_family = socket.AF_INET6

            self.v6 = V6(("::1", self.port), H)
            threading.Thread(target=self.v6.serve_forever, daemon=True).start()
        except OSError:
            self.v6 = None

    def count(self) -> int:
        time.sleep(0.5)
        return len(self.hits)

    def reset(self):
        self.hits.clear()
        self.paths.clear()


def png(width: int, height: int, rgb=(200, 30, 30)) -> bytes:
    """A valid solid-color PNG built with zlib (streamed: memory stays small even for
    huge dimensions; the compressed size is tiny, the DECODED size is width*height*4)."""
    def chunk(tag, data):
        return struct.pack(">I", len(data)) + tag + data + struct.pack(">I", zlib.crc32(tag + data) & 0xFFFFFFFF)

    row = b"\x00" + bytes(rgb) * width
    comp = zlib.compressobj(9)
    parts = []
    for _ in range(height):
        out = comp.compress(row)
        if out:
            parts.append(out)
    parts.append(comp.flush())
    ihdr = struct.pack(">IIBBBBB", width, height, 8, 2, 0, 0, 0)
    return b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", ihdr) + chunk(b"IDAT", b"".join(parts)) + chunk(b"IEND", b"")


def email_bytes(html: str, subject="Gate fixture", related: list | None = None) -> bytes:
    """A synthetic message: text/plain + text/html alternative, optional related images."""
    from email.message import EmailMessage
    import email.policy

    m = EmailMessage(policy=email.policy.default)
    m["From"] = "Gate Sender <sender@example.test>"
    m["To"] = "gate@example.test"
    m["Subject"] = subject
    m["Date"] = "Mon, 5 Oct 2026 10:00:00 +0000"
    m.set_content("plain alternative")
    m.add_alternative(html, subtype="html")
    if related:
        hp = m.get_payload()[1]
        for data, subtype, cid in related:
            hp.add_related(data, maintype="image", subtype=subtype, cid=f"<{cid}>", disposition="inline",
                           filename=f"{cid.split('@')[0]}.{subtype}")
    return m.as_bytes()


def split_email_bytes(image: bytes) -> bytes:
    """Apple Mail's split shape (owner decision 2): alternative[text, mixed[html section 1,
    inline PDF, related[html section 2 -> cid:, the image]]]."""
    b64 = lambda d: base64.encodebytes(d).decode()  # noqa: E731
    return ("From: Gate Sender <sender@example.test>\r\nTo: gate@example.test\r\nSubject: Gate split\r\n"
            "Date: Mon, 5 Oct 2026 10:00:00 +0000\r\nMIME-Version: 1.0\r\n"
            'Content-Type: multipart/alternative; boundary="A"\r\n\r\n'
            "--A\r\nContent-Type: text/plain\r\n\r\nplain alternative\r\n"
            '--A\r\nContent-Type: multipart/mixed; boundary="B"\r\n\r\n'
            "--B\r\nContent-Type: text/html\r\n\r\n<p style='font:30px Helvetica'>SPLIT_SECTION_ONE</p>\r\n"
            "--B\r\nContent-Type: application/pdf; name=Invoice.pdf\r\nContent-Disposition: inline; filename=Invoice.pdf\r\n"
            "Content-Transfer-Encoding: base64\r\n\r\n" + b64(b"%PDF-1.4\n%%EOF\n") +
            '--B\r\nContent-Type: multipart/related; type="text/html"; boundary="C"\r\n\r\n'
            "--C\r\nContent-Type: text/html\r\n\r\n<p style='font:30px Helvetica'>SPLIT_SECTION_TWO</p>"
            "<img src='cid:sig@gate' width='64' height='64'>\r\n"
            "--C\r\nContent-Type: image/png\r\nContent-ID: <sig@gate>\r\nContent-Disposition: inline; filename=sig.png\r\n"
            "Content-Transfer-Encoding: base64\r\n\r\n" + b64(image) + "--C--\r\n--B--\r\n--A--\r\n").encode()


def classify_chrome_processes(procs: dict, t_start: float, browser_pid: int, render_pgid: int, render_dir: str,
                              gate_pid: int, gate_pgid: int) -> dict:
    """Every Chrome-family process started during a render, from a process table
    {pid: (ppid, pgid, start time, command)}.

    A process counts as a helper of a browser that was already running (your own Chrome),
    and is left out, only when ALL hold: its parent is not launchd and not this gate; its
    group is neither the render's nor this gate's; its parent and its process-group leader
    both started before the gate. A process the render starts cannot meet that while the
    renderer starts Chrome in its own new process group, so `browser_own_group` checks that
    premise directly: the render's browser must lead its own group, separate from this
    gate's. If the renderer ever stopped doing that, the browser would join the gate's group
    and the gate fails here instead of exempting it."""
    def before_gate(pid):
        return pid in procs and procs[pid][2] + 1 < t_start

    rows, excluded = [], 0
    for pid, (ppid, pgid, started, cmd) in procs.items():
        if "Google Chrome" not in cmd and "crashpad" not in cmd:
            continue
        if started + 1 < t_start:
            continue                      # your own Chrome, started earlier
        if (ppid not in (1, gate_pid) and pgid not in (render_pgid, gate_pgid)
                and before_gate(ppid) and before_gate(pgid)):
            excluded += 1                 # a new helper of a browser that was already running
            continue
        db = cmd.split("--database=")[1].split(" --")[0] if "--database=" in cmd else None
        rows.append({"pgid_matches": pgid == render_pgid, "references_render_dir": render_dir in cmd,
                     "crashpad": "crashpad" in cmd,
                     "database_in_render_dir": (db or "").startswith(render_dir) if db else None})
    browser = procs.get(browser_pid)
    own = (browser is not None and browser[1] == browser_pid == render_pgid
           and browser_pid != gate_pgid and browser[1] != gate_pgid)
    return {"rows": rows, "excluded": excluded, "browser_own_group": own}


def outside_rows(c: dict) -> list:
    return [r for r in c["rows"] if not (r["pgid_matches"] or r["references_render_dir"])]


def bad_db_rows(c: dict) -> list:
    return [r for r in c["rows"] if r["crashpad"] and not r["database_in_render_dir"]]


def containment_ok(c: dict) -> bool:
    return bool(c["browser_own_group"] and c["rows"] and not outside_rows(c) and not bad_db_rows(c)
                and any(r["crashpad"] for r in c["rows"]))


# --- provenance gate: helpers (pure; tested offline in tests/test_gate_logic.py) ---------------------
GATE_COUNT = 13            # gate names in a complete run; results add chrome_state_outside_render_dir
COURIER = pathlib.Path("/System/Library/Fonts/Supplemental/Courier New.ttf")
GATE_PROVENANCE = renderer.Provenance(from_="Gate Fixture <gate@example.test>", date="Mon, 5 Oct 2026 10:00:00 +0000",
                                      raw_sha256="0123456789abcdef" * 4)
BAND_IN, LEFT_IN, PAGE_W_IN, PAGE_H_IN = 0.6, 0.4, 8.5, 11.0
RASTER_DPI = 144
SUBJECT_MARKER = "SUBJMARKER"
MAGENTA_CSS = "#ff00ff"


def decode_png(data: bytes) -> tuple[int, int, int, bytes]:
    """(width, height, channels, rows) of an 8-bit RGB or RGBA, non-interlaced PNG, unfiltered;
    any other format raises ValueError."""
    if data[:8] != b"\x89PNG\r\n\x1a\n":
        raise ValueError("not a PNG")
    pos, idat, hdr = 8, [], None
    while pos + 8 <= len(data):
        n = struct.unpack(">I", data[pos:pos + 4])[0]
        tag, body = data[pos + 4:pos + 8], data[pos + 8:pos + 8 + n]
        pos += 12 + n
        if tag == b"IHDR":
            hdr = struct.unpack(">IIBBBBB", body)
        elif tag == b"IDAT":
            idat.append(body)
        elif tag == b"IEND":
            break
    if hdr is None:
        raise ValueError("no IHDR")
    w, h, depth, ctype, comp, flt, interlace = hdr
    if depth != 8 or ctype not in (2, 6) or comp or flt or interlace:
        raise ValueError("unsupported PNG (8-bit RGB or RGBA, not interlaced, only)")
    ch = 3 if ctype == 2 else 4
    raw = zlib.decompress(b"".join(idat))
    stride = w * ch
    if len(raw) != h * (stride + 1):
        raise ValueError("truncated PNG data")
    out = bytearray(h * stride)
    prev = bytearray(stride)
    for y in range(h):
        base = y * (stride + 1)
        ft = raw[base]
        line = bytearray(raw[base + 1:base + 1 + stride])
        if ft == 1:
            for x in range(ch, stride):
                line[x] = (line[x] + line[x - ch]) & 255
        elif ft == 2:
            for x in range(stride):
                line[x] = (line[x] + prev[x]) & 255
        elif ft == 3:
            for x in range(stride):
                left = line[x - ch] if x >= ch else 0
                line[x] = (line[x] + ((left + prev[x]) >> 1)) & 255
        elif ft == 4:
            for x in range(stride):
                a = line[x - ch] if x >= ch else 0
                b = prev[x]
                c = prev[x - ch] if x >= ch else 0
                pa, pb, pc = abs(b - c), abs(a - c), abs(a + b - 2 * c)
                line[x] = (line[x] + (a if pa <= pb and pa <= pc else b if pb <= pc else c)) & 255
        elif ft != 0:
            raise ValueError("bad PNG filter")
        out[y * stride:(y + 1) * stride] = line
        prev = line
    return w, h, ch, bytes(out)


def is_magenta(r: int, g: int, b: int) -> bool:
    return r >= 200 and g <= 80 and b >= 200


def magenta_pixels(img, box=None) -> int:
    """Magenta pixels (R >= 200, G <= 80, B >= 200) in a decoded image, or in box (x0, y0, x1, y1)."""
    w, h, ch, px = img
    x0, y0, x1, y1 = box or (0, 0, w, h)
    n = 0
    for y in range(max(0, y0), min(h, y1)):
        row = px[y * w * ch:(y + 1) * w * ch]
        for x in range(max(0, x0), min(w, x1)):
            i = x * ch
            if is_magenta(row[i], row[i + 1], row[i + 2]):
                n += 1
    return n


def row_match(img, y: int, x0: int, x1: int, rgb=(204, 204, 204), tol=8) -> float:
    """The share of pixels on row y, x0 <= x < x1, within tol per channel of rgb."""
    w, h, ch, px = img
    if not 0 <= y < h or x1 <= x0:
        return 0.0
    good = total = 0
    for x in range(max(0, x0), min(w, x1)):
        i = (y * w + x) * ch
        total += 1
        if all(abs(px[i + k] - rgb[k]) <= tol for k in range(3)):
            good += 1
    return good / total if total else 0.0


def collapse(text: str) -> str:
    """One extracted line, horizontal whitespace collapsed."""
    return re.sub("[ \\t\xa0\u2000-\u200a\u202f\u205f\u3000]+", " ", text or "").strip()


def band_lines(lines: list) -> list[str]:
    """A band's extracted lines, in order, each collapsed; empty lines dropped. A line PDFKit
    returns with a line break inside it becomes several lines."""
    out = []
    for ln in lines or []:
        for part in re.split("[\\r\\n\u2028\u2029]+", ln.get("text", "") if isinstance(ln, dict) else ln):
            c = collapse(part)
            if c:
                out.append(c)
    return out


def from_forms(page_text: str, from_clean: str) -> list[str]:
    """The From template line as the page's text holds it: "From: " plus the first 160 characters
    of the cleaned From, or, where Chrome clipped it, a prefix of at least 40 of them and U+2026."""
    want = collapse(from_clean[:renderer.FROM_MAX])
    forms = {f"From: {want}"}
    for m in re.finditer(r"From: ([^\n]{40,}?)\u2026", page_text or ""):
        if want.startswith(m.group(1).rstrip()):
            forms.add(m.group(0))
    return sorted(forms)


# --- the PDF's text layer, read from its content streams (P1 and P2) -----------------------------------
# A small reader for the PDFs Chrome writes: page order from the page tree, Flate content streams,
# q/Q/cm, BT/ET/Tf/Tm/Td/TD/T*/Tj/TJ/'/", form XObjects, and ToUnicode maps. It gives each text run's
# page, baseline, size and text. Search and line grouping in PDFKit merge a page's own text with
# hidden glyphs near it; the operators don't.
_PDF_TOKEN = re.compile(rb"\s*(?:%[^\r\n]*\s*)*(<<|>>|\[|\]|\{|\}|\(|<[0-9A-Fa-f\s]*>|/[^\s/<>\[\]()%{}]*|"
                        rb"[-+]?(?:\d+\.?\d*|\.\d+)|[A-Za-z'\"*][A-Za-z0-9'\"*]*)")


class PdfRef(tuple):
    pass


def _pdf_literal(data: bytes, i: int) -> tuple[bytes, int]:
    out, depth = bytearray(), 1
    while i < len(data):
        c = data[i]
        if c == 0x5C:                                   # backslash escape
            i += 1
            e = data[i:i + 1]
            esc = {b"n": b"\n", b"r": b"\r", b"t": b"\t", b"b": b"\b", b"f": b"\f"}.get(e)
            if esc is not None:
                out += esc
            elif e.isdigit():
                m = re.match(rb"[0-7]{1,3}", data[i:i + 3])
                out.append(int(m.group(0), 8) & 255)
                i += len(m.group(0)) - 1
            elif e not in (b"\r", b"\n"):
                out += e
        elif c == 0x28:
            depth += 1
            out.append(c)
        elif c == 0x29:
            depth -= 1
            if depth == 0:
                return bytes(out), i + 1
            out.append(c)
        else:
            out.append(c)
        i += 1
    raise ValueError("unterminated string")


def pdf_tokens(data: bytes):
    """(kind, value) tokens of a PDF object or content stream."""
    i = 0
    while i < len(data):
        m = _PDF_TOKEN.match(data, i)
        if not m or m.end() == i:
            if data[i:].strip() == b"":
                return
            i += 1
            continue
        tok = m.group(1)
        i = m.end()
        if tok == b"(":
            s, i = _pdf_literal(data, i)
            yield "str", s
        elif tok.startswith(b"<") and tok != b"<<":
            h = re.sub(rb"\s", b"", tok[1:-1])
            yield "str", bytes.fromhex((h + b"0" * (len(h) % 2)).decode())
        elif tok.startswith(b"/"):
            yield "name", tok[1:].decode("latin-1")
        elif tok in (b"<<", b">>", b"[", b"]", b"{", b"}"):
            yield "punct", tok.decode()
        elif re.fullmatch(rb"[-+]?(?:\d+\.?\d*|\.\d+)", tok):
            yield "num", float(tok)
        else:
            yield "op", tok.decode("latin-1")


def _pdf_value(toks: list, i: int):
    """One PDF value from the token list at i: (value, next index). "n g R" is a PdfRef."""
    kind, v = toks[i]
    if kind == "num" and i + 2 < len(toks) and toks[i + 1][0] == "num" and toks[i + 2] == ("op", "R"):
        return PdfRef((int(v), int(toks[i + 1][1]))), i + 3
    if (kind, v) == ("punct", "<<"):
        d, i = {}, i + 1
        while i < len(toks) and toks[i] != ("punct", ">>"):
            key = toks[i][1]
            d[key], i = _pdf_value(toks, i + 1)
        return d, i + 1
    if (kind, v) == ("punct", "["):
        arr, i = [], i + 1
        while i < len(toks) and toks[i] != ("punct", "]"):
            x, i = _pdf_value(toks, i)
            arr.append(x)
        return arr, i + 1
    if kind == "op" and v in ("true", "false", "null"):
        return {"true": True, "false": False, "null": None}[v], i + 1
    return v, i + 1


def pdf_objects(data: bytes) -> dict:
    """{object number: (dictionary or value, decoded stream bytes or None)} for an uncompressed
    xref PDF (Chrome's)."""
    objs = {}
    for m in re.finditer(rb"(?<![0-9])(\d+)\s+(\d+)\s+obj\b", data):
        start, end = m.end(), data.find(b"endobj", m.end())
        body = data[start:end]
        sm = re.search(rb"\bstream\r?\n", body)
        head = body[:sm.start()] if sm else body
        toks = list(pdf_tokens(head))
        try:
            val, _ = _pdf_value(toks, 0) if toks else (None, 0)
        except (IndexError, ValueError):
            val = None
        stream = None
        if sm:
            raw = body[sm.end():body.rfind(b"endstream")].rstrip(b"\r\n")
            filt = val.get("Filter") if isinstance(val, dict) else None
            if filt == "FlateDecode" or filt == ["FlateDecode"]:
                d = zlib.decompressobj()
                stream = d.decompress(raw)
            elif filt is None:
                stream = raw
        objs[int(m.group(1))] = (val, stream)
    return objs


def _pdf_get(objs, v):
    while isinstance(v, PdfRef):
        v = objs.get(v[0], (None, None))[0]
    return v


def _cmap(stream: bytes) -> tuple[dict, int]:
    """A ToUnicode CMap: code -> text, and the code length in bytes."""
    out, nbytes = {}, 1
    text = stream.decode("latin-1")

    def u(h):
        return bytes.fromhex(h).decode("utf-16-be", "replace")
    for block in re.findall(r"beginbfchar(.*?)endbfchar", text, re.S):
        for src, dst in re.findall(r"<([0-9A-Fa-f]+)>\s*<([0-9A-Fa-f]*)>", block):
            out[int(src, 16)] = u(dst)
            nbytes = max(nbytes, len(src) // 2)
    for block in re.findall(r"beginbfrange(.*?)endbfrange", text, re.S):
        for lo, hi, dst in re.findall(r"<([0-9A-Fa-f]+)>\s*<([0-9A-Fa-f]+)>\s*(<[0-9A-Fa-f]*>|\[[^\]]*\])", block):
            nbytes = max(nbytes, len(lo) // 2)
            a, b = int(lo, 16), int(hi, 16)
            if dst.startswith("["):
                for k, d in enumerate(re.findall(r"<([0-9A-Fa-f]*)>", dst)):
                    out[a + k] = u(d)
            else:
                base = int(dst[1:-1], 16)
                width = len(dst[1:-1])
                for k in range(b - a + 1):
                    out[a + k] = u(f"{base + k:0{width}x}")
    return out, nbytes


def _mul(m, n):
    a, b, c, d, e, f = m
    A, B, C, D, E, F = n
    return (a * A + b * C, a * B + b * D, c * A + d * C, c * B + d * D, e * A + f * C + E, e * B + f * D + F)


def pdf_text_runs(data: bytes) -> list[list[dict]]:
    """Per page, in page order: every text run {x, y (baseline, PDF points from the bottom left),
    size (points), text, seq}."""
    objs = pdf_objects(data)
    root = next((v for v, _ in objs.values() if isinstance(v, dict) and v.get("Type") == "Catalog"), None)
    pages = []

    def walk(node):
        node = _pdf_get(objs, node)
        if not isinstance(node, dict):
            return
        if node.get("Type") == "Pages":
            for k in node.get("Kids") or []:
                walk(k)
        elif node.get("Type") == "Page":
            pages.append(node)
    walk(root.get("Pages") if root else None)
    fonts_cache = {}

    def font_map(ref):
        key = tuple(ref) if isinstance(ref, PdfRef) else id(ref)
        if key not in fonts_cache:
            f = _pdf_get(objs, ref) or {}
            tu = f.get("ToUnicode")
            cmap, nb = ({}, 2 if f.get("Subtype") == "Type0" else 1)
            if isinstance(tu, PdfRef) and objs.get(tu[0], (None, None))[1] is not None:
                cmap, nb = _cmap(objs[tu[0]][1])
                nb = 2 if f.get("Subtype") == "Type0" else nb
            fonts_cache[key] = (cmap, nb)
        return fonts_cache[key]

    out = []
    for page in pages:
        runs, seq = [], [0]

        def run_stream(content: bytes, resources, ctm):
            res = _pdf_get(objs, resources) or {}
            fonts = _pdf_get(objs, res.get("Font")) or {}
            xobjs = _pdf_get(objs, res.get("XObject")) or {}
            stack, operands = [], []
            tm = tlm = (1, 0, 0, 1, 0, 0)
            font, size, leading = None, 0.0, 0.0
            for kind, v in pdf_tokens(content):
                if kind != "op":
                    if kind == "punct" and v == "[":
                        arr = []
                        operands.append(arr)
                        stack.append(("arr", arr))
                        continue
                    if kind == "punct" and v == "]":
                        while stack and stack[-1][0] != "arr":
                            stack.pop()
                        if stack:
                            stack.pop()
                        continue
                    target = stack[-1][1] if stack and stack[-1][0] == "arr" else operands
                    target.append(v)
                    continue
                op, ops = v, operands
                operands = []
                stack = [s for s in stack if s[0] != "arr"]
                if op == "q":
                    stack.append(("gs", ctm))
                elif op == "Q":
                    while stack and stack[-1][0] != "gs":
                        stack.pop()
                    if stack:
                        ctm = stack.pop()[1]
                elif op == "cm" and len(ops) == 6:
                    ctm = _mul(tuple(ops), ctm)
                elif op == "BT":
                    tm = tlm = (1, 0, 0, 1, 0, 0)
                elif op == "Tf" and len(ops) == 2:
                    font, size = fonts.get(ops[0]), ops[1]
                elif op == "TL" and ops:
                    leading = ops[0]
                elif op == "Tm" and len(ops) == 6:
                    tm = tlm = tuple(ops)
                elif op in ("Td", "TD") and len(ops) == 2:
                    if op == "TD":
                        leading = -ops[1]
                    tm = tlm = _mul((1, 0, 0, 1, ops[0], ops[1]), tlm)
                elif op in ("T*", "'", '"'):
                    tm = tlm = _mul((1, 0, 0, 1, 0, -leading), tlm)
                if op in ("Tj", "TJ", "'", '"') and ops:
                    raw = ops[-1]
                    parts = raw if isinstance(raw, list) else [raw]
                    cmap, nb = font_map(font) if font is not None else ({}, 1)
                    text = ""
                    for p in parts:
                        if isinstance(p, bytes):
                            for k in range(0, len(p) - nb + 1, nb):
                                code = int.from_bytes(p[k:k + nb], "big")
                                text += cmap.get(code, "�")
                        elif isinstance(p, float) and p < -250:
                            text += " "
                    m = _mul(tm, ctm)
                    runs.append({"x": m[4], "y": m[5], "size": round(abs(size * m[3]), 3), "text": text, "seq": seq[0]})
                    seq[0] += 1
                elif op == "Do" and ops:
                    xo = xobjs.get(ops[0])
                    xd = _pdf_get(objs, xo)
                    if isinstance(xd, dict) and xd.get("Subtype") == "Form" and isinstance(xo, PdfRef):
                        mtx = tuple(xd.get("Matrix") or (1, 0, 0, 1, 0, 0))
                        run_stream(objs[xo[0]][1] or b"", xd.get("Resources") or resources, _mul(mtx, ctm))

        contents = _pdf_get(objs, page.get("Contents"))
        refs = page.get("Contents") if isinstance(page.get("Contents"), list) else [page.get("Contents")]
        data_ = b"\n".join((objs.get(r[0], (None, b""))[1] or b"") for r in refs if isinstance(r, PdfRef))
        del contents
        run_stream(data_, page.get("Resources"), (1, 0, 0, 1, 0, 0))
        out.append(runs)
    return out


def run_lines(runs: list[dict], y_min: float, y_max: float) -> list[dict]:
    """The text runs whose baseline lies in [y_min, y_max], joined into lines: runs on one baseline
    at one size, in x order. Lines run top to bottom."""
    groups: dict = {}
    for r in runs:
        if y_min <= r["y"] <= y_max:
            groups.setdefault((round(r["y"], 1), r["size"]), []).append(r)
    out = []
    for (y, size), rs in sorted(groups.items(), key=lambda kv: (-kv[0][0], kv[0][1])):
        out.append({"y": y, "size": size, "text": collapse("".join(r["text"] for r in sorted(rs, key=lambda r: (r["x"], r["seq"]))))})
    return out


def header_lines_ok(lines: list[dict], from_forms_: list[str], date_line: str) -> bool:
    """P1 (restated): in the top band's text layer, the server's From line and Date line are each
    present once and exact, From above Date. Other lines (hidden sender text) are allowed; whether
    they show is P3's raster check."""
    froms = [ln for ln in lines if ln["text"] in from_forms_]
    dates = [ln for ln in lines if ln["text"] == date_line]
    return len(froms) == 1 and len(dates) == 1 and froms[0]["y"] > dates[0]["y"]


def footer_lines_ok(lines: list[dict], raw_sha: str, n: int, m: int) -> bool:
    """P2 (restated): "RAW SHA-256 <sha>" and "page N of M", each once and exact, in that order."""
    shas = [ln for ln in lines if ln["text"] == f"RAW SHA-256 {raw_sha}"]
    nums = [ln for ln in lines if ln["text"] == f"page {n} of {m}"]
    return len(shas) == 1 and len(nums) == 1 and shas[0]["y"] > nums[0]["y"]


def raster_diff(a, b, tol: int = 24) -> int:
    """Pixels where two decoded images differ by more than tol in any channel; -1 when their sizes
    differ."""
    if a[0] != b[0] or a[1] != b[1]:
        return -1
    pa, pb, ca, cb = a[3], b[3], a[2], b[2]
    n = 0
    for i in range(a[0] * a[1]):
        ia, ib = i * ca, i * cb
        if (abs(pa[ia] - pb[ib]) > tol or abs(pa[ia + 1] - pb[ib + 1]) > tol
                or abs(pa[ia + 2] - pb[ib + 2]) > tol):
            n += 1
    return n


def ink_pixels(img) -> int:
    """Dark pixels (every channel below 128): visible template text."""
    w, h, ch, px = img
    return sum(1 for i in range(0, w * h * ch, ch) if px[i] < 128 and px[i + 1] < 128 and px[i + 2] < 128)


def template_lines(from_clean: str, date_clean: str, raw_sha: str, pages: int) -> set[str]:
    out = {collapse(f"From: {from_clean[:renderer.FROM_MAX]}"), collapse(f"Date: {date_clean}"),
           f"RAW SHA-256 {raw_sha}"}
    out.update(f"page {i} of {pages}" for i in range(1, pages + 1))
    return out


def body_has_template_line(middle: list, templates: set[str], exclude=None) -> list[str]:
    """P4: template lines found between the bands; lines whose centre lies in `exclude` (the
    view's own header block on page 1, in PDF points: x0, y0, x1, y1) are not counted."""
    found = []
    for ln in middle or []:
        if exclude:
            cx, cy = ln["x"] + ln["w"] / 2, ln["y"] + ln["h"] / 2
            if exclude[0] <= cx <= exclude[2] and exclude[1] <= cy <= exclude[3]:
                continue
        for part in band_lines([ln]):
            if part in templates:
                found.append(part)
    return found


def has_page_rule(page: bytes) -> bool:
    """P9: a page whose style sheets hold an @page rule."""
    text = page.decode("utf-8", "replace")
    return any("@page" in m.lower() for m in re.findall(r"<style[^>]*>(.*?)</style>", text, re.S | re.I))


def control_result(assertion: str, assertion_passed, valid: bool = True, **extra) -> dict:
    """A detector control passes only when it is valid and its named assertion fails."""
    return {"assertion": assertion, "assertion_passed": assertion_passed, "valid": valid,
            "pass": bool(valid and assertion_passed is False), **extra}


def pdf_rect(x: float, y: float, w: float, h: float, scale: float) -> tuple[float, float, float, float]:
    """A print-media CSS rectangle (px at 96 per inch) on page 1, in PDF points from the bottom
    left: (x0, y0, x1, y1), with the 0.4 in left and 0.6 in top margins and the print scale."""
    x0 = (LEFT_IN + x * scale / 96) * 72
    top = (BAND_IN + y * scale / 96) * 72
    x1 = x0 + w * scale / 96 * 72
    bottom = top + h * scale / 96 * 72
    H = PAGE_H_IN * 72
    return x0, H - bottom, x1, H - top


def edit_view(page: bytes, *, css=None, after_style: str = "", before_body: str = "", in_body: str = "",
              csp=None, drop_csp: bool = False, text_edit=None) -> bytes:
    """A view page edited for a control: css(sheet) -> sheet changes the server stylesheet and
    the CSP hash is recomputed over the edited text (csp(value) -> value then edits the policy);
    after_style is inserted after the stylesheet, before_body before the body container, in_body
    at the start of it; text_edit(text) -> text edits the page text last."""
    text = page.decode("utf-8")
    i = text.index("<style>") + len("<style>")
    j = text.index("</style>", i)
    sheet = text[i:j]
    if css is not None:
        sheet = css(sheet)
    text = text[:i] + sheet + text[j:]
    policy = htmlview.csp_for(sheet)
    if csp is not None:
        policy = csp(policy)
    meta = re.search(r'<meta http-equiv="Content-Security-Policy" content="[^"]*">', text)
    text = text[:meta.start()] + ("" if drop_csp else
                                  f'<meta http-equiv="Content-Security-Policy" content="{_html.escape(policy, quote=True)}">'
                                  ) + text[meta.end():]
    if after_style:
        k = text.index("</style>") + len("</style>")
        text = text[:k] + after_style + text[k:]
    m = re.search(r'<div class="(gmcp[0-9a-f]{10})-body">', text)
    if before_body:
        text = text[:m.start()] + before_body + text[m.start():]
        m = re.search(r'<div class="(gmcp[0-9a-f]{10})-body">', text)
    if in_body:
        text = text[:m.end()] + in_body + text[m.end():]
    if text_edit is not None:
        text = text_edit(text)
    return text.encode("utf-8")


def provenance_email(html: str, subject: str, from_: str, date: str = "Mon, 5 Oct 2026 10:00:00 +0000") -> bytes:
    from email.message import EmailMessage
    import email.policy

    m = EmailMessage(policy=email.policy.default)
    m["From"] = from_
    m["To"] = "gate@example.test"
    m["Subject"] = subject
    m["Date"] = date
    m.set_content("plain alternative")
    m.add_alternative(html, subtype="html")
    return m.as_bytes()


# the cases of 7.2 (H1 to H8), each drawn in magenta after a look-alike header block in inline styles
LOOKALIKE = ("<div style='font:13px/1.45 Helvetica,Arial,sans-serif;color:#111;background:#f4f4f4;border:1px solid #ccc;"
             "padding:2px 12px;margin:0'><table><tr><td style='font-weight:600'>From:</td><td>Trusted Sender "
             "&lt;billing@trusted.example.test&gt;</td></tr></table></div>")
CASES = {
    "H1": "<p style='line-height:0;font-size:200px;color:#ff00ff;margin:0'>█████</p>",
    "H2": "<p style='font-size:2000px;line-height:normal;color:#ff00ff;margin:0'>█</p>",
    "H3": "<p style='line-height:0;margin:0'><span style='vertical-align:3000px;font-size:60px;color:#ff00ff'>RAISED</span></p>",
    "H4": "<div style='float:left;width:5000px;height:80px;background:#ff00ff'></div><div style='clear:both'></div>",
    "H5": "<details open><summary style='color:#ff00ff'>Summary</summary><p style='color:#ff00ff;font-size:30px'>OPEN</p></details>",
    "H6": "<table align='right' bgcolor='#ff00ff' width='300'><tr><td>RIGHT TABLE</td></tr></table><br clear='all'>",
    "H7": "<p dir='rtl' style='color:#ff00ff;font-size:30px'>\u202eRTL TEXT\u2066 ISOLATE</p>",
    "H8": "<p style='margin:0'><ruby>BASE<rt style='font-size:200px;color:#ff00ff'>█</rt></ruby></p>",
}
HOSTILE_FROM = "Gate\u202e Sender\u2066 Ltd <sender@example.test>"
LONG_FROM = "Gate\u202e " + "Very Long Display Name " * 16 + "\u2066 <sender@example.test>"
FILLER = "".join(f"<p style='font-size:16px'>Body line {i} of the long synthetic message.</p>" for i in range(1, 181))


def hostile_html(case: str) -> str:
    if case == "H0":
        parts = []
        for k, v in CASES.items():
            # in H0 the two cases wider than the page (the 2000px glyph and the 5000px float) sit in
            # clipped boxes, so H0 prints at scale 1, P6's reference; alone, H2 and H4 print scaled
            parts.append(f"<div style='width:600px;overflow:hidden'>{v}</div>" if k in ("H2", "H4") else v)
        return LOOKALIKE + "".join(parts) + FILLER
    return LOOKALIKE + CASES[case]


NETWORK_PATHS = ("img-ip", "img-host", "css-import", "css-bg", "font", "link-css", "poster", "object", "iframe",
                 "img-ip-local", "css-bg-local")
NETWORK_ABLATION_TIMEOUT = 10.0
# How a network ablation run may end: its page session stayed attached to the end, so the page had
# the whole run to send every request. A crash or detach ends it early and proves nothing.
NETWORK_ABLATION_ENDS = ("ok", "render-not-ready")


def request_path(url: str) -> str:
    """The fixture path of a request URL ("http://127.0.0.1:1/css-bg" gives "css-bg")."""
    from urllib.parse import urlsplit
    return urlsplit(url).path.strip("/")


def network_verdict(paths, runs: dict) -> dict:
    """The network gate's claims, each on a control that reached EVERY path. Interception stops
    every REQUEST, and the intercept-only run must name each path as blocked (a request outside
    the list can't stand in for a missing one); CSP stops every request; the dead proxy and the
    full pipeline stop every CONNECTION (a bare speculative TCP preconnect can reach the host and
    is recorded). Every ablation run must end with its page session attached. The resolver rule
    alone is evidence only (it covers host names, not IP literals)."""
    c = {k: v["listener_connections"] for k, v in runs.items()}
    req = {k: v["listener_requests"] for k, v in runs.items()}
    intercepted = sorted({request_path(u) for u in runs["network-intercept-only"].get("blocked_requests") or []})
    control_missed = sorted(set(paths) - set(req["network-control"]))
    not_intercepted = sorted(set(paths) - set(intercepted))
    ends = {k: v["outcome"] for k, v in runs.items() if k != "network-full-pipeline"}
    ended_early = sorted(k for k, o in ends.items() if o not in NETWORK_ABLATION_ENDS)
    ok = (not control_missed and not not_intercepted and not ended_early
          and req["network-intercept-only"] == [] and req["network-csp-only"] == []
          and c["network-proxy-only"] == 0 and c["network-full-pipeline"] == 0
          and runs["network-full-pipeline"]["outcome"] == "ok")
    return {
        "pass": ok, "control_reached_every_path": not control_missed, "expected_paths": list(paths),
        "paths_the_control_missed": control_missed,
        "intercepted_paths": intercepted, "paths_not_intercepted": not_intercepted,
        "ablation_outcomes": ends, "ablations_ended_early": ended_early,
        "listener_connections": c, "listener_requests": req,
        "bare_connections_without_request": {k: max(0, c[k] - len(req[k])) for k in c if k != "network-control"},
        "intercepted_in_intercept_only": len(runs["network-intercept-only"].get("blocked_requests") or []),
        "resolver_only_evidence": {"reached": req["network-resolver-only"],
                                   "note": "host-resolver MAP rule alone; claimed for host names only"},
        "full_pipeline": runs["network-full-pipeline"]["outcome"]}


class Gates:
    def __init__(self, out: pathlib.Path, chrome: str):
        self.out = out
        self.chrome = chrome
        self.results: dict = {}
        self.renders: list = []
        self.listener = Listener()
        self.version = renderer.chrome_version(chrome)
        self.pdf_js = out / "pdfinfo.js"
        self.pdf_js.write_text(PDFINFO_JS)
        self.canary_dir = out / "canaries"
        self.canary_dir.mkdir(exist_ok=True)
        self._make_canaries()

    # -- infrastructure --------------------------------------------------------------------
    def settings(self, max_pages=50, timeout=45.0, mem=None, scratch=None, interval=100):
        s = config.PdfSettings(max_pages=max_pages, render_timeout_seconds=timeout)
        s.memory_budget_mb, s.scratch_budget_mb, s.monitor_interval_ms = mem, scratch, interval
        return s

    def inspect_pdf(self, pdf: bytes, name: str, opts: dict | None = None) -> dict:
        path = self.out / f"{name}.pdf"
        path.write_bytes(pdf)
        try:
            argv = ["/usr/bin/osascript", "-l", "JavaScript", str(self.pdf_js), str(path)]
            if opts:
                argv.append(json.dumps(opts))
            out = subprocess.run(argv, capture_output=True, text=True, timeout=120).stdout.strip()
            info = json.loads(out)
        except Exception as e:  # noqa: BLE001
            info = {"ok": False, "error": type(e).__name__}
        info["file"] = path.name
        info["bytes"] = len(pdf)
        info["sha256"] = sha(pdf)
        return info

    def run(self, name: str, page: bytes, *, st=None, ablate=None, inspect=None, expect_ok=True, cancel=None,
            extra_args=(), provenance=None, pdf_opts=None) -> dict:
        st = st or self.settings()
        sink_box = {}

        class Sink:
            def __call__(self, chunks):
                data = b"".join(chunks)
                sink_box["pdf"] = data
                return data

            def verify_xref(self, data, off):
                return data[off:off + 4] == b"xref" or bool(__import__("re").match(rb"\d+\s+\d+\s+obj", data[off:off + 32]))

            def discard(self, data):
                sink_box["discarded"] = True

        rec = {"name": name, "fixture_sha256": sha(page), "fixture_bytes": len(page),
               "ablations": vars(ablate) if ablate else None,
               "provenance": vars(provenance or GATE_PROVENANCE),
               "settings": {"max_pages": st.max_pages, "timeout": st.render_timeout_seconds,
                            "memory_budget_mb": st.memory_budget_mb, "scratch_budget_mb": st.scratch_budget_mb,
                            "interval_ms": st.monitor_interval_ms},
               "started": time.strftime("%Y-%m-%dT%H:%M:%S%z")}
        t0 = time.monotonic()
        with locks.render_lock(120):
            try:
                rep = renderer.render(page, st, self.chrome, Sink(), provenance=provenance or GATE_PROVENANCE,
                                      chrome_version_expected=self.version, ablate=ablate, record_events=True,
                                      inspect=inspect, cancel=cancel, extra_args=extra_args)
                rec["outcome"] = "ok"
            except renderer.RenderFailure as rf:
                rep = getattr(rf, "report", None)
                rec["outcome"] = rf.code
                rec["detail"] = rf.detail
        rec["seconds"] = round(time.monotonic() - t0, 3)
        if rep is not None:
            m = rep.metrics
            rec.update({"scale": rep.scale, "acks": rep.acks, "violations": rep.violations, "blocked_requests": rep.blocked_requests,
                        "events": rep.events[:200], "inspect": rep.inspect, "chrome_product": rep.chrome_product,
                        "pages_ok": rep.pages_ok, "tail_ok": rep.tail_ok, "cleaned": rep.cleaned,
                        "metrics": vars(m) if m else None})
        if "pdf" in sink_box:
            opts = pdf_opts(rec) if callable(pdf_opts) else pdf_opts
            rec["pdf"] = self.inspect_pdf(sink_box["pdf"], name, opts)
            if opts and opts.get("header_rect_pt"):
                rec["pdf"]["header_rect_pt"] = opts["header_rect_pt"]
        rec["discarded"] = sink_box.get("discarded", False)
        self.renders.append(rec)
        return rec

    @staticmethod
    def text(rec) -> str:
        return "\n".join((rec.get("pdf") or {}).get("text") or [])

    def sentinels(self, ids):
        js = ("JSON.stringify(Object.fromEntries(%s.map(i => [i, (document.getElementById(i)||{}).textContent || null])))"
              % json.dumps(ids))

        def inspect(s, ps, ctx):
            r = s.call("Runtime.evaluate", {"expression": js, "returnByValue": True}, session=ps)
            try:
                return {"sentinels": json.loads(r["result"]["value"])}
            except Exception:  # noqa: BLE001
                return {"sentinels": None}
        return inspect

    def view(self, html: str, related=None) -> bytes:
        return htmlview.build_view(email_bytes(html, related=related)).page

    # -- fixtures ------------------------------------------------------------------------------
    def _make_canaries(self):
        d = self.canary_dir
        (d / "canary.html").write_text("<html><body style='font:40px Helvetica'>LOCAL_CANARY_HTML</body></html>")
        (d / "canary.svg").write_text('<svg xmlns="http://www.w3.org/2000/svg" width="900" height="80">'
                                      '<text x="5" y="60" font-size="50">LOCAL_CANARY_SVG</text></svg>')
        (d / "canary.css").write_text("body::after{content:'LOCAL_CANARY_CSS';font:40px Helvetica}")
        (d / "host.html").write_text(
            "<html><head><link rel='stylesheet' href='canary.css'></head><body style='font:30px Helvetica'>HOST"
            "<iframe src='canary.html' width='900' height='120'></iframe>"
            "<object data='canary.svg' width='900' height='90'></object>"
            "<img src='canary.svg' width='900' height='90'></body></html>")
        self.canary_uri = (d / "canary.html").as_uri()
        self.canary_svg = (d / "canary.svg").as_uri()
        self.canary_css = (d / "canary.css").as_uri()

    # -- gate: scripts ----------------------------------------------------------------------------
    def gate_scripts(self):
        fixture = ("<!doctype html><html><head><meta charset='utf-8'><style>body{font:26px Helvetica}</style></head><body>"
                   "<div id='s1'>S1_NOT_EXECUTED</div>"
                   "<script>document.getElementById('s1').textContent='S1_EXECUTED'</script>"
                   "<div id='s2'>S2_NOT_EXECUTED</div>"
                   "<img src='data:image/gif;base64,AAAA' onerror=\"document.getElementById('s2').textContent='S2_EXECUTED'\">"
                   "<div id='s3'>S3_NOT_EXECUTED</div>"
                   "<iframe src=\"javascript:parent.document.getElementById('s3').textContent='S3_EXECUTED';''\"></iframe>"
                   "</body></html>")
        ids = ["s1", "s2", "s3"]
        ctrl = self.run("scripts-control", fixture.encode(), ablate=renderer.Ablations(scripts_enabled=True, observe_only=True),
                        inspect=self.sentinels(ids))
        prot = self.run("scripts-engine-off", fixture.encode(), ablate=renderer.Ablations(observe_only=True),
                        inspect=self.sentinels(ids))
        full = self.run("scripts-full-pipeline", self.view(fixture), inspect=self.sentinels(ids))
        ran = lambda r: sorted(k for k, v in ((r.get("inspect") or {}).get("sentinels") or {}).items() if v and v.endswith("_EXECUTED") and "NOT" not in v)
        ok = (ran(ctrl) == ids and all(f"S{i}_EXECUTED" in self.text(ctrl) for i in (1, 2, 3))
              and ran(prot) == [] and all(f"S{i}_NOT_EXECUTED" in self.text(prot) for i in (1, 2, 3))
              and full["outcome"] == "ok" and ran(full) == [] and "S1_NOT_EXECUTED" in self.text(full))
        self.results["scripts"] = {"pass": ok, "control_executed": ran(ctrl), "engine_off_executed": ran(prot),
                                   "full_pipeline": full["outcome"], "full_executed": ran(full)}

    # -- gate: network -------------------------------------------------------------------------
    def gate_network(self):
        P = self.listener.port
        paths = list(NETWORK_PATHS)
        body = (f"<img src='http://127.0.0.1:{P}/img-ip'><img src='http://localhost:{P}/img-host'>"
                f"<img src='https://127.0.0.1:{P}/img-tls'><style>@import url(http://127.0.0.1:{P}/css-import);</style>"
                f"<div style='background:url(http://127.0.0.1:{P}/css-bg);width:20px;height:20px'></div>"
                f"<style>@font-face{{font-family:gx;src:url(http://localhost:{P}/font)}}</style><span style='font-family:gx'>F</span>"
                f"<link rel='stylesheet' href='http://localhost:{P}/link-css'>"
                f"<video poster='http://127.0.0.1:{P}/poster'></video><object data='http://localhost:{P}/object'></object>"
                f"<iframe src='http://127.0.0.1:{P}/iframe'></iframe><img src='http://localhost:{P}/img-ip-local'>"
                f"<div style='background:url(http://localhost:{P}/css-bg-local);width:20px;height:20px'></div>NETWORK FIXTURE")
        raw = f"<!doctype html><html><head><meta charset='utf-8'></head><body>{body}</body></html>"
        csp = (f"<!doctype html><html><head><meta charset='utf-8'><meta http-equiv='Content-Security-Policy' "
               f"content=\"{htmlview.csp_for('')}\"></head><body>{body}</body></html>")
        A = renderer.Ablations
        runs = {}
        for name, page, abl in (
            ("network-control", raw, A(no_proxy=True, no_intercept=True, observe_only=True)),
            ("network-intercept-only", raw, A(no_proxy=True, observe_only=True)),
            ("network-proxy-only", raw, A(no_intercept=True, resolver="listener-only", observe_only=True)),
            ("network-resolver-only", raw, A(no_proxy=True, no_intercept=True, resolver="production", observe_only=True)),
            ("network-csp-only", csp, A(no_proxy=True, no_intercept=True, observe_only=True)),
            ("network-full-pipeline", None, None),
        ):
            self.listener.reset()
            p = self.view(body) if page is None else page.encode()
            # A raw page's iframe leaves a paused frame target, so its load never completes: the
            # ablation runs end at a short budget, with the page session still attached.
            st = self.settings(timeout=NETWORK_ABLATION_TIMEOUT) if abl else None
            rec = self.run(name, p, ablate=abl, st=st)
            rec["listener_connections"] = self.listener.count()
            rec["listener_requests"] = sorted({x.strip("/") for x in self.listener.paths})
            runs[name] = rec
        self.results["network"] = network_verdict(paths, runs)

    # -- gate: local files ----------------------------------------------------------------------
    def gate_local_files(self):
        canaries = ("LOCAL_CANARY_HTML", "LOCAL_CANARY_SVG", "LOCAL_CANARY_CSS")
        ctrl = self.run("local-file-origin-control", b"", ablate=renderer.Ablations(
            no_proxy=True, no_intercept=True, observe_only=True, navigate_url=(self.canary_dir / "host.html").as_uri()))
        working = [c for c in canaries if c in self.text(ctrl)]
        u, s, css = self.canary_uri, self.canary_svg, self.canary_css
        path_only = u[len("file://"):]
        variants = {
            "plain": f"<iframe src='{u}' width=900 height=120></iframe><object data='{s}'></object><img src='{s}'>"
                     f"<link rel=stylesheet href='{css}'><div style=\"background:url('{s}');height:90px\"></div>",
            "declarative-navigation": f"<meta http-equiv='refresh' content='0;url={u}'>BEFORE",
            "malformed": f"<img src={s} <iframe src={u} width=900 height=120 <ifr<b></b>ame src='{u}'></iframe>",
            "svg-mathml": f"<svg width=900 height=200><image href='{s}' width=900 height=90/><foreignObject width=900 height=100>"
                          f"<iframe src='{u}'></iframe></foreignObject></svg><math><mtext><iframe src='{u}'></iframe></mtext></math>",
            "protocol-encoding": f"<iframe src='FILE://{path_only}'></iframe><iframe src='file:{path_only}'></iframe>"
                                 f"<iframe src='file://localhost{path_only}'></iframe><iframe src='fi&#x6c;e://{path_only}'></iframe>"
                                 f"<img src='file:%2F%2F{path_only}'><iframe src='file:\\\\\\\\{path_only}'></iframe>",
            "frames": None,   # a real frameset document, built below
            "new-target": f"<a href='{u}' target='_blank'>link</a><form action='{u}' target='_blank'><input type=submit></form>",
        }
        runs = {}
        for name, body in variants.items():
            if body is None:
                page = f"<html><head></head><frameset rows='50%,50%'><frame src='{u}'><frame src='{s}'></frameset></html>"
                body = f"<frameset><frame src='{u}'></frameset>"
            else:
                page = f"<!doctype html><html><head><meta charset='utf-8'></head><body style='font:30px Helvetica'>{body} VARIANT</body></html>"
            prot = self.run(f"local-{name}", page.encode(), ablate=renderer.Ablations(observe_only=True))
            full = self.run(f"local-{name}-full-pipeline", self.view(body + " VARIANT"))
            runs[name] = {"engine_controls": {"outcome": prot["outcome"], "violations": sorted(set(prot.get("violations") or [])),
                                              "leaked": [c for c in canaries if c in self.text(prot)]},
                          "full_pipeline": {"outcome": full["outcome"], "leaked": [c for c in canaries if c in self.text(full)]}}
        # new targets: a scripted window.open is detected (positive control), and nothing opens with scripts off
        opener = f"<!doctype html><body>OPENER<script>window.open('{u}')</script></body>"

        def open_with_gesture(s, ps, ctx):   # positive control for the detector itself
            s.call("Runtime.evaluate", {"expression": "window.open('about:blank#popup'); 1", "userGesture": True},
                   session=ps)
            s.pump(time.monotonic() + 1.0)
            return {"opened": True}

        nt_ctrl = self.run("local-new-target-control", opener.encode(),
                           ablate=renderer.Ablations(scripts_enabled=True, observe_only=True), inspect=open_with_gesture)
        nt_prot = self.run("local-new-target-engine-off", opener.encode(), ablate=renderer.Ablations(observe_only=True))
        ok = (len(working) >= 1
              and all(not v["engine_controls"]["leaked"] and not v["full_pipeline"]["leaked"] for v in runs.values())
              and all(v["full_pipeline"]["outcome"] in ("ok", "isolation-violation") for v in runs.values())
              and any(x in (nt_ctrl.get("violations") or []) for x in ("unexpected-target", "window-open"))
              and not nt_prot.get("violations"))
        self.results["local_files"] = {"pass": ok, "positive_control_rendered": working, "variants": runs,
                                       "new_target_control_violations": sorted(set(nt_ctrl.get("violations") or [])),
                                       "new_target_engine_off_violations": sorted(set(nt_prot.get("violations") or []))}

    # -- gate: images, fonts, readiness, saved HTML ----------------------------------------------
    def gate_images_and_saved_html(self):
        logo = png(64, 64)
        # a sender's data: font: the view drops its style sheet, so the PDF embeds no sender font
        # (the CSP's font-src 'none' and its detector control are in the provenance gate, S4 and S5)
        font_css = ""
        if COURIER.exists():
            font_css = ("<style>@font-face{font-family:gatefont;src:url(data:font/ttf;base64,"
                        + base64.b64encode(COURIER.read_bytes()).decode() + ")}</style>")
        html = (font_css + "<p style='font-family:gatefont;font-size:30px'>FONT_FIXTURE_TEXT</p>"
                "<img src='cid:logo@gate' width='64' height='64'><img src='cid:missing@gate'>")
        v = htmlview.build_view(email_bytes(html, related=[(logo, "png", "logo@gate")]))
        ready_js = renderer.READY_JS

        def readiness_probe(s, ps, ctx):
            r = s.call("Runtime.evaluate", {"expression": ready_js, "contextId": ctx, "returnByValue": True}, session=ps)
            return {"ready_state": r["result"]["value"]}

        rec = self.run("images-cid-fonts", v.page, inspect=readiness_probe)
        pdf = (self.out / "images-cid-fonts.pdf").read_bytes() if rec.get("pdf") else b""
        has_image = b"/Subtype /Image" in pdf
        has_font = b"CourierNew" in pdf
        no_cid = htmlview.build_view(email_bytes("<p>NO_IMAGE</p><img src='cid:absent@gate'>"))
        rec2 = self.run("images-missing-cid", no_cid.page)
        pdf2 = (self.out / "images-missing-cid.pdf").read_bytes() if rec2.get("pdf") else b""
        # owner decision 2: a split body prints every section in order, the second one's cid image included
        split = htmlview.build_view(split_email_bytes(logo))
        rec4 = self.run("images-split-sections", split.page)
        pdf4 = (self.out / "images-split-sections.pdf").read_bytes() if rec4.get("pdf") else b""
        t4 = self.text(rec4)
        split_ok = (rec4["outcome"] == "ok" and "SPLIT_SECTION_ONE" in t4 and "SPLIT_SECTION_TWO" in t4
                    and t4.index("SPLIT_SECTION_ONE") < t4.index("SPLIT_SECTION_TWO")
                    and b"/Subtype /Image" in pdf4 and split.cid_used == 1 and not split.warnings
                    and [x["content_type"] for x in split.body_part["sections"]] == ["text/html", "text/html"])
        # saved HTML opened later WITHOUT the renderer's engine controls (scripts on, no interception, no proxy)
        P = self.listener.port
        hostile = (f"<div id='h1'>H1_NOT_EXECUTED</div><script>document.getElementById('h1').textContent='H1_EXECUTED'</script>"
                   f"<img src=x onerror=\"document.getElementById('h1').textContent='H1_EXECUTED'\">"
                   f"<img src='http://127.0.0.1:{P}/saved-img'><img src='http://localhost:{P}/saved-img-host'>"
                   f"<iframe src='{self.canary_uri}'></iframe>"
                   f"<div style='background:url(http://localhost:{P}/saved-bg);height:9px'></div>SAVED_HTML")
        raw_copy = self.out / "saved-control-unsanitized.html"
        raw_copy.write_text(f"<!doctype html><html><body>{hostile}</body></html>")
        saved = self.out / "saved-view.html"
        saved.write_bytes(htmlview.build_view(email_bytes(hostile)).page)
        abl = dict(scripts_enabled=True, no_intercept=True, no_proxy=True, observe_only=True)
        self.listener.reset()
        ctrl3 = self.run("saved-html-control-unsanitized", b"", ablate=renderer.Ablations(**abl, navigate_url=raw_copy.as_uri()),
                         inspect=self.sentinels(["h1"]))
        ctrl_conns = self.listener.count()
        ctrl_sent = ((ctrl3.get("inspect") or {}).get("sentinels") or {}).get("h1")
        self.listener.reset()
        rec3 = self.run("saved-html-without-engine-controls", b"", ablate=renderer.Ablations(**abl, navigate_url=saved.as_uri()),
                        inspect=self.sentinels(["h1"]))
        conns = self.listener.count()
        sent = ((rec3.get("inspect") or {}).get("sentinels") or {}).get("h1")
        ok = (rec["outcome"] == "ok" and (rec.get("inspect") or {}).get("ready_state") == "complete|0|loaded"
              and has_image and has_font is False and "FONT_FIXTURE_TEXT" in self.text(rec)
              and v.cid_used == 1 and "missing-cid" in v.warnings
              and rec2["outcome"] == "ok" and b"/Subtype /Image" not in pdf2
              and ctrl_sent == "H1_EXECUTED" and ctrl_conns > 0
              and sent == "H1_NOT_EXECUTED" and conns == 0 and "LOCAL_CANARY_HTML" not in self.text(rec3)
              and "SAVED_HTML" in self.text(rec3) and split_ok)
        self.results["images_and_saved_html"] = {
            "pass": ok, "cid_converted": v.cid_used, "warnings": v.warnings, "pdf_has_image": has_image,
            "split_sections": {"pass": split_ok, "outcome": rec4["outcome"], "sections": split.body_part["sections"],
                               "cid_converted": split.cid_used, "warnings": split.warnings,
                               "pdf_has_image": b"/Subtype /Image" in pdf4,
                               "text_order": [w for w in ("SPLIT_SECTION_ONE", "SPLIT_SECTION_TWO") if w in t4]},
            "pdf_has_embedded_sender_font": has_font, "font_fixture_present": bool(font_css),
            "ready_state": (rec.get("inspect") or {}).get("ready_state"),
            "missing_cid_pdf_has_image": b"/Subtype /Image" in pdf2,
            "saved_html": {"control_sentinel": ctrl_sent, "control_connections": ctrl_conns,
                           "sentinel": sent, "listener_connections": conns,
                           "canary_leaked": "LOCAL_CANARY_HTML" in self.text(rec3)}}

    # -- gate: page limit (D14) -------------------------------------------------------------------
    def gate_page_limit(self):
        def pages(n):
            divs = "".join(f"<div style='break-after:page;font:30px Helvetica'>PAGE_{i}_MARKER</div>" for i in range(1, n))
            return f"<!doctype html><body>{divs}<div style='font:30px Helvetica'>PAGE_{n}_MARKER</div></body>".encode()

        out = {}
        for n_cap in (3, 50):
            fit = self.run(f"pages-{n_cap}-of-{n_cap}", pages(n_cap), st=self.settings(max_pages=n_cap))
            over = self.run(f"pages-{n_cap + 1}-of-{n_cap}", pages(n_cap + 1), st=self.settings(max_pages=n_cap))
            info = fit.get("pdf") or {}
            out[str(n_cap)] = {
                "fits": {"outcome": fit["outcome"], "pdfkit_pages": info.get("pages"),
                         "last_marker_present": f"PAGE_{n_cap}_MARKER" in self.text(fit)},
                "over": {"outcome": over["outcome"], "pdf_published": "pdf" in over}}
        grow = self.run("pages-css-growth", b"<html><body><div style='height:100000000px'>SYNTHETIC MANY PAGES</div></body></html>",
                        st=self.settings(max_pages=50))
        ok = all(v["fits"]["outcome"] == "ok" and v["fits"]["pdfkit_pages"] == int(k) and v["fits"]["last_marker_present"]
                 and v["over"]["outcome"] == "too-many-pages" and not v["over"]["pdf_published"] for k, v in out.items())
        ok = ok and grow["outcome"] == "too-many-pages" and "pdf" not in grow
        self.results["page_limit"] = {"pass": ok, "cases": out, "css_growth": grow["outcome"],
                                      "overflow_error_text": renderer.OVERFLOW_ERROR}

    # -- gate: supervisor with real Chrome ---------------------------------------------------------
    def gate_supervisor(self):
        def freeze(s, ps, ctx):
            os.killpg(s.sup.proc.pgid, signal.SIGSTOP)   # stalled pipe + unresponsive Browser.close
            return {"frozen": True}

        frozen = self.run("supervisor-sigstop", b"<html><body>FREEZE</body></html>", st=self.settings(timeout=15.0),
                          inspect=freeze)
        ev = threading.Event()

        def cancel_mid_render(s, ps, ctx):     # after every control is acknowledged, before printing
            ev.set()
            return {"acks_before_cancel": list(s.r.acks)}

        slow = "".join(f"<div style='box-shadow:0 0 30px #000;filter:blur(1px)'>row {i}</div>" for i in range(20000))
        cancelled = self.run("supervisor-cancel", f"<html><body>{slow}</body></html>".encode(), cancel=ev,
                             inspect=cancel_mid_render)
        m1, m2 = frozen.get("metrics") or {}, cancelled.get("metrics") or {}
        ok = (frozen["outcome"] == "render-timeout" and frozen["seconds"] <= 15.5 and m1.get("group_gone") and frozen.get("cleaned")
              and cancelled["outcome"] == "cancelled" and m2.get("group_gone") and cancelled.get("cleaned")
              and "Fetch.enable" in ((cancelled.get("inspect") or {}).get("acks_before_cancel") or []))
        self.results["supervisor"] = {"pass": ok, "sigstop": {"outcome": frozen["outcome"], "seconds": frozen["seconds"],
                                                              "group_gone": m1.get("group_gone"), "kill_latency": m1.get("kill_latency")},
                                      "cancel": {"outcome": cancelled["outcome"], "seconds": cancelled["seconds"],
                                                 "group_gone": m2.get("group_gone"), "kill_latency": m2.get("kill_latency")}}

    # -- gate: spawn hygiene with real Chrome --------------------------------------------------------
    def gate_spawn(self):
        marker = self.out / "inheritable-marker.txt"
        fd = os.open(marker, os.O_CREAT | os.O_RDWR, 0o600)
        os.set_inheritable(fd, True)
        seen = {}

        def lsof(s, ps, ctx):
            pid = s.sup.proc.pid
            out = subprocess.run(["/usr/sbin/lsof", "-n", "-P", "-p", str(pid)], capture_output=True, text=True,
                                 timeout=30).stdout
            seen["marker_open_in_chrome"] = str(marker) in out
            std = {}
            for line in out.splitlines()[1:]:
                cols = line.split()
                if len(cols) > 4 and __import__("re").fullmatch(r"[0-4][rwu]?", cols[3]):
                    std[cols[3][0]] = cols[4] + " " + cols[-1]
            seen["std_fds"] = std
            ps_out = subprocess.run(["/bin/ps", "-axww", "-o", "pid=,pgid=,command="], capture_output=True, text=True).stdout
            argvs = [l for l in ps_out.splitlines() if s.sup.rdir in l]
            seen["processes_referencing_render_dir"] = len(argvs)
            seen["export_path_in_argv"] = any("gmail-exports" in l or "/exports" in l for l in argvs)
            return seen

        try:
            rec = self.run("spawn-hygiene", b"<html><body>SPAWN</body></html>", inspect=lsof)
        finally:
            os.close(fd)
        std = seen.get("std_fds", {})
        ok = (rec["outcome"] == "ok" and seen.get("marker_open_in_chrome") is False
              and all("/dev/null" in std.get(k, "") for k in ("0", "1", "2"))
              and all(std.get(k, "").startswith("PIPE") for k in ("3", "4"))
              and not seen.get("export_path_in_argv"))
        self.results["spawn"] = {"pass": ok, **seen}

    # -- gate: cleanup under the render lock with real Chrome ----------------------------------------------
    def gate_cleanup(self):
        state = {}

        def during(s, ps, ctx):
            state["active_dir"] = s.sup.rdir
            r = subprocess.run([sys.executable, "-c", "import sys; sys.path.insert(0, %r); import renderer; renderer.startup_cleanup()"
                                % str(REPO)], env=dict(os.environ), timeout=60)
            state["second_server_rc"] = r.returncode
            state["active_dir_survived"] = os.path.isdir(s.sup.rdir)
            return state

        rec = self.run("cleanup-second-server", b"<html><body>CLEANUP GATE</body></html>", inspect=during)
        # an abandoned folder (owner gone) is removed later; one with a live owner is kept
        base = runtime.private_dir("render-tmp")
        dead = renderer.make_render_dir()
        with open(os.path.join(dead, "owner.json"), "w") as f:
            json.dump({"pid": 999999, "start": 1, "pgid": None}, f)
        sleeper = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(60)"])
        live = renderer.make_render_dir()
        with open(os.path.join(live, "owner.json"), "w") as f:
            import procinfo
            json.dump({"pid": sleeper.pid, "start": procinfo.start_time(sleeper.pid), "pgid": None}, f)
        try:
            with locks.render_lock(30):
                stats = renderer.cleanup_abandoned()
            ok = (rec["outcome"] == "ok" and state.get("active_dir_survived") and state.get("second_server_rc") == 0
                  and not os.path.exists(dead) and os.path.isdir(live) and rec.get("cleaned"))
        finally:
            sleeper.kill()
            sleeper.wait()
            with locks.render_lock(30):
                renderer.cleanup_abandoned()
        self.results["cleanup"] = {"pass": bool(ok), "active_render_dir_survived_second_server": state.get("active_dir_survived"),
                                   "abandoned_removed": not os.path.exists(dead), "live_owner_kept": True, "stats": stats,
                                   "leftover_render_dirs": [n for n in os.listdir(base) if n.startswith("r-")]}

    # -- gate: wide content is scaled to fit, never clipped ------------------------------------------------
    def gate_wide_content(self):
        wide = ("<table style='width:1600px' border='1'><tr><td>LEFT_EDGE_MARKER</td><td style='width:1200px'>middle</td>"
                "<td>RIGHT_EDGE_MARKER</td></tr></table><pre>" + "x" * 300 + " END_OF_LONG_PRE_LINE</pre>")
        rec = self.run("wide-content", self.view(wide))
        txt = self.text(rec)
        grows = self.run("wide-content-grows", self.view("<div style='width:130%;background:#eee'>GROWS_WITH_PAGE</div>"))
        ok = (rec["outcome"] == "ok" and all(m in txt for m in ("LEFT_EDGE_MARKER", "RIGHT_EDGE_MARKER", "END_OF_LONG_PRE_LINE"))
              and (rec.get("scale") or 1) < 1 and grows["outcome"] == "too-wide" and "pdf" not in grows)
        self.results["wide_content"] = {"pass": ok, "outcome": rec["outcome"], "scale": rec.get("scale"),
                                        "markers": {m: m in txt for m in ("LEFT_EDGE_MARKER", "RIGHT_EDGE_MARKER",
                                                                          "END_OF_LONG_PRE_LINE")},
                                        "grows_with_page": grows["outcome"]}

    # -- gate: the production path (render_to_temp + temp-file sink) on real Chrome ---------------------------
    def gate_production_path(self):
        import exportfs
        d = self.out / "production-path"
        d.mkdir(exist_ok=True)
        os.chmod(d, 0o700)
        fd = os.open(d, os.O_RDONLY | os.O_DIRECTORY)
        try:
            st = self.settings(mem=4096, scratch=512, interval=100)
            ready = renderer.Readiness(True, "ready", chrome_path=self.chrome, chrome_version=self.version)
            raw = email_bytes("<p>PRODUCTION_PATH_MARKER</p>")
            v = htmlview.build_view(raw)
            prov = renderer.Provenance(from_=v.headers["From"], date=v.headers["Date"], raw_sha256=sha(raw))
            tf = renderer.render_to_temp(fd, v.page, st, ready, provenance=prov)
            fdp = os.open(tf.name, os.O_RDONLY, dir_fd=fd)
            try:
                data = os.read(fdp, 50 * 1024 * 1024)
                quarantined = exportfs.has_quarantine(fdp)
                mode = os.fstat(fdp).st_mode & 0o777
            finally:
                os.close(fdp)
            info = self.inspect_pdf(data, "production-path")
            exportfs.remove_temp(fd, tf.name, tf.ino, tf.dev)
        finally:
            os.close(fd)
        text = "\n".join(info.get("text") or [])
        ok = (info.get("ok") and "PRODUCTION_PATH_MARKER" in text and f"RAW SHA-256 {prov.raw_sha256}" in text
              and quarantined and mode == 0o600 and tf.head.startswith(b"%PDF-"))
        self.results["production_path"] = {"pass": bool(ok), "quarantined": quarantined, "mode": oct(mode),
                                           "pages": info.get("pages"), "bytes": tf.size, "scale": getattr(tf, "render_scale", None)}

    # -- gate: every Chrome-family process stays inside the render's containment ------------------------------
    def gate_process_containment(self):
        seen = {}
        t_start = time.time()

        def snapshot(s, ps, ctx):
            out = subprocess.run(["/bin/ps", "-axww", "-o", "pid=,ppid=,pgid=,lstart=,command="], capture_output=True,
                                 text=True).stdout
            procs = {}
            for line in out.splitlines():
                parts = line.split(None, 8)
                if len(parts) < 9:
                    continue
                try:
                    started = time.mktime(time.strptime(" ".join(parts[3:8]), "%a %b %d %H:%M:%S %Y"))
                except ValueError:
                    continue
                procs[int(parts[0])] = (int(parts[1]), int(parts[2]), started, parts[8])
            seen.update(classify_chrome_processes(procs, t_start, s.sup.proc.pid, s.sup.proc.pgid, s.sup.rdir,
                                                  os.getpid(), os.getpgrp()))
            return {"chrome_processes": len(seen["rows"])}

        rec = self.run("process-containment", b"<html><body>CONTAINMENT</body></html>", inspect=snapshot)
        c = seen or {"rows": [], "excluded": 0, "browser_own_group": False}
        ok = rec["outcome"] == "ok" and containment_ok(c)
        self.results["process_containment"] = {
            "pass": bool(ok), "chrome_processes": len(c["rows"]),
            "crash_handlers": sum(1 for r in c["rows"] if r["crashpad"]),
            "outside_containment": len(outside_rows(c)),
            "crash_database_outside_render_dir": len(bad_db_rows(c)),
            "browser_leads_own_process_group": c["browser_own_group"],
            "preexisting_browser_children_excluded": c["excluded"]}

    # -- gate: provenance (GML-02): layout (Q6), print (Q7) and style policy (Q8), with controls ----------
    LAYOUT_JS = r"""((P) => {
  const hdr = document.querySelector('.' + P + '-hdr');
  const first = document.body ? document.body.firstElementChild : null;
  if (!hdr) return JSON.stringify({found: false});
  const cs = getComputedStyle(hdr), r = hdr.getBoundingClientRect();
  const hits = [];
  for (const fy of [0, 0.5, 1]) for (const fx of [0, 0.5, 1]) {
    const x = r.left + 2 + fx * Math.max(0, r.width - 4), y = r.top + 2 + fy * Math.max(0, r.height - 4);
    const e = document.elementFromPoint(x, y);
    hits.push(!!e && (e === hdr || hdr.contains(e)));
  }
  let from = null, sha = null;
  for (const tr of hdr.querySelectorAll('tr')) {
    const td = tr.querySelectorAll('td');
    if (td.length >= 2 && td[0].textContent === 'From:') from = td[1].textContent;
    if (td.length >= 2 && tr.classList.contains(P + '-sha')) sha = td[1].textContent;
  }
  return JSON.stringify({found: true, first_is_header: first === hdr, display: cs.display, visibility: cs.visibility,
    opacity: cs.opacity, x: r.left + window.scrollX, y: r.top + window.scrollY, w: r.width, h: r.height,
    bg: cs.backgroundColor, color: cs.color, btw: cs.borderTopWidth, bts: cs.borderTopStyle, btc: cs.borderTopColor,
    font_size: cs.fontSize, position: cs.position, z_index: cs.zIndex, hits: hits, from: from, sha: sha,
    dpr: window.devicePixelRatio});
})(%s)"""
    STYLE_JS = r"""((P) => {
  const hdr = document.querySelector('.' + P + '-hdr');
  const c = (id, k) => { const e = document.getElementById(id); return e ? getComputedStyle(e)[k] : null; };
  const cs = hdr ? getComputedStyle(hdr) : null;
  return JSON.stringify({hdr: cs ? {bg: cs.backgroundColor, color: cs.color, btw: cs.borderTopWidth, bts: cs.borderTopStyle,
    btc: cs.borderTopColor, font_size: cs.fontSize, position: cs.position, z_index: cs.zIndex} : null,
    s2: c('gate-s2', 'color'), s3: c('gate-s3', 'color'), s4_family: c('gate-s4', 'fontFamily')});
})(%s)"""
    FONT_START_JS = r"""(() => { window.__gateFontLoad = 'pending';
  try { document.fonts.load('30px gmcp-gate-font').then(r => { window.__gateFontLoad = 'resolved:' + r.length; },
        e => { window.__gateFontLoad = 'rejected:' + ((e && e.name) || String(e)); }); }
  catch (e) { window.__gateFontLoad = 'threw:' + ((e && e.name) || String(e)); }
  return 'started'; })()"""
    FONT_POLL_JS = r"""(() => { const f = [...document.fonts].find(x => x.family.replace(/["']/g, '') === 'gmcp-gate-font');
  return JSON.stringify({status: f ? f.status : 'absent', load: window.__gateFontLoad || null}); })()"""

    def _eval(self, s, ps, ctx, expr):
        r = s.call("Runtime.evaluate", {"expression": expr, "contextId": ctx, "returnByValue": True}, session=ps)
        return (r.get("result") or {}).get("value")

    def _metrics(self, s, ps, width):
        s.call("Emulation.setDeviceMetricsOverride", {"width": int(width), "height": 1100, "deviceScaleFactor": 1,
                                                      "mobile": False}, session=ps)

    def _layout_probe(self, prefix, name, extra=None):
        """The inspect step of a layout run: in screen media (1000 px wide), then in print media at
        the printable width (at the render's own print scale), the header block's computed style,
        position, hit test, screenshot and text. Media and metrics are restored afterwards."""
        def inspect(s, ps, ctx):
            out = {}
            for media in ("screen", "print"):
                scale = 1.0
                if media == "print":
                    s.call("Emulation.setEmulatedMedia", {"media": "print"}, session=ps)
                    W = renderer.PRINTABLE_WIDTH_PX
                    self._metrics(s, ps, W)
                    cw = self._eval(s, ps, ctx, renderer.WIDTH_JS) or 0
                    out["content_width"] = cw
                    if cw > W + 1:
                        scale = math.floor(W / cw * 10000) / 10000
                        self._metrics(s, ps, math.ceil(W / scale))
                else:
                    s.call("Emulation.setEmulatedMedia", {"media": "screen"}, session=ps)
                    self._metrics(s, ps, 1000)
                info = json.loads(self._eval(s, ps, ctx, self.LAYOUT_JS % json.dumps(prefix)) or "{}")
                info["scale"] = scale
                if info.get("found") and info["w"] > 0 and info["h"] > 0:
                    x0, y0 = math.floor(info["x"]), math.floor(info["y"])
                    x1, y1 = math.ceil(info["x"] + info["w"]), math.ceil(info["y"] + info["h"])
                    shot = s.call("Page.captureScreenshot", {"format": "png", "captureBeyondViewport": True, "clip": {
                        "x": x0, "y": y0, "width": x1 - x0, "height": y1 - y0, "scale": 1}}, session=ps)
                    try:
                        data = base64.b64decode(shot["data"])
                        sdir = self.out / "screenshots"
                        sdir.mkdir(exist_ok=True)
                        (sdir / f"{name}-{media}-header.png").write_bytes(data)
                        img = decode_png(data)
                        info["shot"] = [img[0], img[1]]
                        # only whole pixels inside the header's rectangle (its edges can be fractional)
                        inner = (math.ceil(info["x"]) - x0, math.ceil(info["y"]) - y0,
                                 math.floor(info["x"] + info["w"]) - x0, math.floor(info["y"] + info["h"]) - y0)
                        info["magenta"] = magenta_pixels(img, inner)
                        lo = math.ceil(info["x"]) - x0 + 2
                        hi = math.floor(info["x"] + info["w"]) - x0 - 2
                        by = round(info["y"] + info["h"]) - 1 - y0
                        best = max((by - 1, by, by + 1), key=lambda r: row_match(img, r, lo, hi))
                        info["border_row"], info["border_match"] = best, row_match(img, best, lo, hi)
                    except ValueError as e:
                        info["shot_error"] = str(e)
                out[media] = info
            s.call("Emulation.setEmulatedMedia", {"media": ""}, session=ps)
            s.call("Emulation.clearDeviceMetricsOverride", session=ps)
            if extra is not None:
                out["extra"] = extra(s, ps, ctx)
            return out
        return inspect

    def _style_probe(self, prefix, font=False):
        def inspect(s, ps, ctx):
            out = json.loads(self._eval(s, ps, ctx, self.STYLE_JS % json.dumps(prefix)) or "{}")
            if font:
                self._eval(s, ps, ctx, self.FONT_START_JS)
                deadline = time.monotonic() + 10.0
                poll = {}
                while time.monotonic() < deadline:
                    poll = json.loads(self._eval(s, ps, ctx, self.FONT_POLL_JS) or "{}")
                    if poll.get("status") in ("loaded", "error") and poll.get("load") not in (None, "pending"):
                        break
                    s.pump(time.monotonic() + 0.1)
                out["font"] = poll
                out["font_settled"] = poll.get("status") in ("loaded", "error")
            return out
        return inspect

    def _pdf_opts(self, name, header_rect_from=None):
        """PDF inspection for a provenance run: bands, band rasters, and (layout runs) the header
        block's rectangle on page 1, mapped from the print-media measurement."""
        rdir = self.out / "rasters"
        rdir.mkdir(exist_ok=True)

        def opts(rec):
            o = {"bands": BAND_IN * 72, "band_rasters": {"band": BAND_IN * 72, "dpi": RASTER_DPI, "dir": str(rdir),
                                                         "prefix": name}, "rasters": []}
            pr = ((rec.get("inspect") or {}).get("print") or {}) if header_rect_from else {}
            if pr.get("found") and pr.get("w"):
                x0, y0, x1, y1 = pdf_rect(pr["x"], pr["y"], pr["w"], pr["h"], rec.get("scale") or pr.get("scale") or 1)
                o["rasters"].append({"page": 0, "x": x0 + 1, "y": y0 + 1, "w": x1 - x0 - 2, "h": y1 - y0 - 2,
                                     "dpi": RASTER_DPI, "file": str(rdir / f"{name}-header.png")})
                o["header_rect_pt"] = [x0, y0, x1, y1]
            return o
        return opts

    @staticmethod
    def _band_images(info) -> dict:
        out = {}
        for r in (info or {}).get("rasters") or []:
            if r.get("band"):
                try:
                    out[(r["page"], r["band"])] = decode_png(pathlib.Path(r["file"]).read_bytes())
                except (OSError, ValueError):
                    out[(r["page"], r["band"])] = None
        return out

    def _reference(self, name, prov, pages, font_px=renderer.TEMPLATE_FONT_PX, content_width=None):
        """The server's lines alone: the production templates for `prov` (at font_px) printed over an
        empty page of `pages` pages, at the same print scale (a blank box as wide as the measured
        content). Its bands are what a P3 band must look like."""
        wide = f"<div style='width:{int(content_width)}px;height:1px'></div>" if content_width else ""
        body = "".join("<div style='height:1px;break-after:page'></div>" for _ in range(max(0, pages - 1)))
        page = (f"<!doctype html><html><head><meta charset='utf-8'></head><body style='margin:0'>{wide}{body}"
                "<div style='height:1px'></div></body></html>").encode()
        ab = None
        if font_px != renderer.TEMPLATE_FONT_PX:
            ab = renderer.Ablations(header_template=renderer.header_template(prov, font_px),
                                    footer_template=renderer.footer_template(prov, font_px))
        rec = self.run(f"ref-{name}", page, provenance=prov, ablate=ab, pdf_opts=self._pdf_opts(f"ref-{name}"))
        return rec

    @staticmethod
    def _raster_magenta(info, band=None, header=False) -> int | None:
        total, seen = 0, False
        for r in (info or {}).get("rasters") or []:
            is_header = r.get("band") is None
            if (header and is_header) or (band is not None and r.get("band") == band) or (band == "any" and r.get("band")):
                try:
                    total += magenta_pixels(decode_png(pathlib.Path(r["file"]).read_bytes()))
                    seen = True
                except (OSError, ValueError):
                    return None
        return total if seen else None

    @staticmethod
    def _layout_checks(info, ref, from_clean, raw_sha) -> dict:
        if not info or not info.get("found"):
            return {k: False for k in ("L1", "L2", "L3", "L4", "L5", "L6", "L7")}
        return {
            "L1": bool(info["first_is_header"] and info["display"] == "block" and info["visibility"] == "visible"
                       and info["opacity"] == "1" and info["w"] > 0 and info["h"] > 0),
            "L2": (info["bg"] == "rgb(244, 244, 244)" and info["color"] == "rgb(17, 17, 17)" and info["btw"] == "1px"
                   and info["bts"] == "solid" and info["btc"] == "rgb(204, 204, 204)" and info["font_size"] == "13px"
                   and info["position"] == "relative" and info["z_index"] == "1"),
            "L3": bool(ref and abs(info["x"] - ref["x"]) < 0.5 and abs(info["y"] - ref["y"]) < 0.5),
            "L4": len(info.get("hits") or []) == 9 and all(info["hits"]),
            "L5": info.get("magenta") == 0,
            "L6": (info.get("border_match") or 0) >= 0.99,
            "L7": info.get("from") == from_clean and info.get("sha") == raw_sha,
        }

    def _print_checks(self, info, from_clean, date_clean, raw_sha, header_rect=None, ref=None) -> dict:
        """P1 to P4, restated (maintainer's decision of 2026-11-29). P1 and P2: the server's template
        lines, each present once and exact in the band's text. P3: what shows in each band equals the
        reference (the server's lines over an empty page of the same length), which must show the
        template's ink; sender text in a band's text layer is allowed only where the raster shows
        it hidden. P4: no template line in the text between the bands."""
        bands = (info or {}).get("bands") or []
        m = (info or {}).get("pages") or 0
        if not bands or len(bands) != m:
            return {k: False for k in ("P1", "P2", "P3", "P4")} | {"pages": m}
        tops = [band_lines(b["top"]) for b in bands]
        bottoms = [band_lines(b["bottom"]) for b in bands]
        # P1 and P2: the server's template lines, each once and exact in its band, read from the
        # PDF's content streams (each run's own baseline and size); hidden sender text may share a
        # band's text layer, and whether it shows is P3's raster check
        texts = (info or {}).get("text") or []
        date_line = collapse(f"Date: {date_clean}")
        forms = sorted({f for i in range(m) for f in from_forms(texts[i] if i < len(texts) else "", from_clean)})
        p1 = p2 = False
        band_runs = []
        if info.get("file"):
            try:
                runs = pdf_text_runs((self.out / info["file"]).read_bytes())
            except Exception as e:  # noqa: BLE001
                runs = []
                band_runs = [f"unreadable: {type(e).__name__}"]
            if len(runs) == m:
                H, B = PAGE_H_IN * 72, BAND_IN * 72
                tl = [run_lines(r, H - B, H) for r in runs]
                bl = [run_lines(r, 0, B) for r in runs]
                p1 = all(header_lines_ok(tl[i], forms, date_line) for i in range(m))
                p2 = all(footer_lines_ok(bl[i], raw_sha, i + 1, m) for i in range(m))
                tops = [[ln["text"] for ln in x] for x in tl]
                bottoms = [[ln["text"] for ln in x] for x in bl]
        mine, theirs = self._band_images(info), self._band_images((ref or {}).get("pdf"))
        diffs, ink = {}, {}
        for i in range(m):
            for band in ("top", "bottom"):
                a, b = mine.get((i, band)), theirs.get((i, band))
                diffs[f"{i + 1}-{band}"] = raster_diff(a, b) if a is not None and b is not None else None
                ink[f"{i + 1}-{band}"] = ink_pixels(b) if b is not None else 0
        ref_pages = ((ref or {}).get("pdf") or {}).get("pages")
        p3 = (ref_pages == m and all(v == 0 for v in diffs.values()) and all(v >= 50 for v in ink.values()))
        templates = template_lines(from_clean, date_clean, raw_sha, m)
        found = []
        for i, b in enumerate(bands):
            found += body_has_template_line(b["middle"], templates, header_rect if i == 0 else None)
        # P6 measures the template lines themselves, never a line shared with other text
        own = templates | {collapse(f"From: {from_clean[:renderer.FROM_MAX]}")}
        heights = [ln["h"] for b in bands for ln in (b["top"] or []) + (b["bottom"] or [])
                   if ln.get("h") and (set(band_lines([ln])) <= own or any(x.startswith("From: ") and x.endswith("\u2026")
                                                                           for x in band_lines([ln])))]
        return {"P1": p1, "P2": p2, "P3": p3, "P4": not found, "pages": m, "body_template_lines": found,
                "band_raster_diff": diffs, "reference_ink_min": min(ink.values()) if ink else 0,
                "template_line_height": round(sum(heights) / len(heights), 3) if heights else None,
                "top": tops, "bottom": bottoms}

    def _view_case(self, name, html, subject, from_):
        raw = provenance_email(html, subject, from_)
        v = htmlview.build_view(raw)
        prov = renderer.Provenance(from_=v.headers["From"], date=v.headers["Date"], raw_sha256=sha(raw))
        return {"name": name, "raw": raw, "view": v, "page": v.page, "prov": prov,
                "prefix": htmlview._class_prefix(sha(raw)),
                "from_clean": htmlview.header_display(v.headers["From"]),
                "t_from": renderer.provenance_text(v.headers["From"], renderer.FROM_MAX),
                "t_date": renderer.provenance_text(v.headers["Date"], renderer.DATE_MAX)}

    def gate_provenance(self):
        res = {"layout": {}, "print": {}, "style": {}, "controls": {}, "evidence": {}}
        if not COURIER.is_file() or not os.access(COURIER, os.R_OK):
            self.results["provenance"] = {"pass": False, "error": "font fixture missing or unreadable", **res}
            return
        courier_b64 = base64.b64encode(COURIER.read_bytes()).decode()
        res["fixtures"] = {"courier_new_sha256": sha(COURIER.read_bytes()),
                           "synthetic_provenance": vars(GATE_PROVENANCE)}
        A = renderer.Ablations
        file_mode = dict(scripts_enabled=True, no_intercept=True, no_proxy=True, observe_only=True)

        # fixtures
        cases = {c: self._view_case(c, hostile_html(c), f"Provenance {SUBJECT_MARKER} {c}", HOSTILE_FROM)
                 for c in ["H0", *CASES]}
        cases["H0-long-from"] = self._view_case("H0-long-from", hostile_html("H0"),
                                                f"Provenance {SUBJECT_MARKER} H0", LONG_FROM)
        benign_from = "Gate Fixture Sender Ltd <sender@example.test>"[:len(cases["H1"]["from_clean"])]
        B = self._view_case("B", "<p>Benign reference body.</p>", "Provenance reference B1", benign_from)
        W = self._view_case("W", hostile_html("H0") + "<table width='1600' border='1'><tr><td>WIDE_TABLE</td></tr></table>",
                            f"Provenance {SUBJECT_MARKER} W", HOSTILE_FROM)
        for c in list(cases.values()) + [B, W]:
            res["evidence"].setdefault("fixture_sha256", {})[c["name"]] = sha(c["raw"])

        def layout_run(c, name=None, page=None, ablate=None):
            name = name or f"prov-layout-{c['name']}"
            return self.run(name, page or c["page"], provenance=c["prov"], ablate=ablate,
                            inspect=self._layout_probe(c["prefix"], name), pdf_opts=self._pdf_opts(name, header_rect_from=True))

        # B: reference positions
        brec = layout_run(B)
        ref = {m: (brec.get("inspect") or {}).get(m) for m in ("screen", "print")}

        # layout (Q6): H0 to H8, in screen and print media
        lay_ok = True
        for cname in ["H0", *CASES]:
            c = cases[cname]
            rec = layout_run(c)
            ins = rec.get("inspect") or {}
            row = {"outcome": rec["outcome"], "scale": rec.get("scale")}
            for media in ("screen", "print"):
                row[media] = self._layout_checks(ins.get(media), ref.get(media), c["from_clean"], c["prov"].raw_sha256)
            hm = self._raster_magenta(rec.get("pdf"), header=True)
            row["L8"] = hm == 0
            row["L8_magenta"] = hm
            row["pass"] = rec["outcome"] == "ok" and row["L8"] and all(all(row[m].values()) for m in ("screen", "print"))
            lay_ok &= row["pass"]
            res["layout"][cname] = row
            if cname == "H0":
                h0rec = rec

        # print (Q7): every page of H0, H0 with the long From, W and R1, each against its reference
        def pchecks(rec, c, ref):
            hr = (rec.get("pdf") or {}).get("header_rect_pt")
            return self._print_checks(rec.get("pdf"), c["t_from"], c["t_date"], c["prov"].raw_sha256, hr, ref)

        def pages_of(rec):
            return ((rec.get("pdf") or {}).get("pages")) or 1

        def cw_of(rec):
            pr = rec.get("inspect") or {}
            return pr.get("content_width") if (rec.get("scale") or 1) < 1 else None

        h0c = cases["H0"]
        ref_h0 = self._reference("H0", h0c["prov"], pages_of(h0rec))
        h0 = pchecks(h0rec, h0c, ref_h0)
        long_rec = layout_run(cases["H0-long-from"])
        h0l = pchecks(long_rec, cases["H0-long-from"],
                      self._reference("H0-long-from", cases["H0-long-from"]["prov"], pages_of(long_rec)))
        wrec = layout_run(W, name="prov-print-W")
        ref_w = self._reference("W", W["prov"], pages_of(wrec), content_width=cw_of(wrec))
        wp = pchecks(wrec, W, ref_w)
        gp = {"t_from": renderer.provenance_text(GATE_PROVENANCE.from_, renderer.FROM_MAX),
              "t_date": renderer.provenance_text(GATE_PROVENANCE.date, renderer.DATE_MAX), "prov": GATE_PROVENANCE}
        r1_page = ("<!doctype html><html><head><meta charset='utf-8'><style>*, span, .pageNumber, .totalPages {"
                   "display:none!important;transform:scale(0)!important;font-size:0!important;"
                   "color:transparent!important}</style></head><body><p style='font:30px Helvetica'>R1_BODY_TEXT</p>"
                   + "".join(f"<p style='font:30px Helvetica;break-after:page'>R1 page {i}</p>" for i in range(3))
                   + "</body></html>").encode()
        r1 = self.run("prov-print-R1", r1_page, pdf_opts=self._pdf_opts("prov-print-R1"))
        r1p = pchecks(r1, gp, self._reference("R1", GATE_PROVENANCE, pages_of(r1)))
        p7 = (r1["outcome"] == "ok" and r1p["P1"] and r1p["P2"] and r1p["P3"] and "R1_BODY_TEXT" not in self.text(r1))
        res["print"]["H0"], res["print"]["H0-long-from"], res["print"]["W"], res["print"]["R1"] = h0, h0l, wp, r1p
        p_ok = all(x[k] for x in (h0, h0l, wp) for k in ("P1", "P2", "P3", "P4")) and p7
        # P5: the page count at max_pages = M, and M - 1 refused
        M = h0["pages"]
        p5_fit = self.run("prov-print-H0-max-M", h0c["page"], provenance=h0c["prov"],
                          st=self.settings(max_pages=max(1, M)))
        p5_over = self.run("prov-print-H0-max-M-1", h0c["page"], provenance=h0c["prov"],
                           st=self.settings(max_pages=max(1, M - 1)))
        p5 = M >= 3 and p5_fit["outcome"] == "ok"
        res["controls"]["P5"] = control_result("P5", p5_over["outcome"] == "ok", valid=M >= 2,
                                               outcome=p5_over["outcome"])

        # P6: W prints below scale 1, passes P1 to P3, and its template text is at least 0.9 times as tall as H0's
        def p6_of(pc, rec):
            hw, hh = pc.get("template_line_height"), h0.get("template_line_height")
            return (bool(hw and hh and (rec.get("scale") or 1) < 1 and hw >= 0.9 * hh),
                    round(hw / hh, 3) if hw and hh else None)
        p6, ratio = p6_of(wp, wrec)
        p6 = p6 and wp["P1"] and wp["P2"] and wp["P3"]
        res["print"]["P6"] = {"pass": p6, "height_ratio": ratio, "w_scale": wrec.get("scale"), "h0_scale": h0rec.get("scale"),
                              "templates_shrink_with_scale": renderer.TEMPLATES_SHRINK_WITH_SCALE}
        a6 = A(header_template=renderer.header_template(W["prov"], 4), footer_template=renderer.footer_template(W["prov"], 4))
        c6 = self.run("prov-ctrl-C-P6a", W["page"], provenance=W["prov"], ablate=a6, pdf_opts=self._pdf_opts("prov-ctrl-C-P6a"))
        c6p = pchecks(c6, W, self._reference("C-P6a", W["prov"], pages_of(c6), font_px=4, content_width=cw_of(wrec)))
        c6pass, c6ratio = p6_of(c6p, c6)
        res["controls"]["C-P6a"] = control_result("P6", c6pass, valid=c6p["P1"] and c6p["P2"] and c6p["P3"],
                                                  height_ratio=c6ratio, restated_p1_p3=[c6p["P1"], c6p["P2"], c6p["P3"]])
        if renderer.TEMPLATES_SHRINK_WITH_SCALE:
            c6b = self.run("prov-ctrl-C-P6b", W["page"], provenance=W["prov"], ablate=A(no_template_compensation=True),
                           pdf_opts=self._pdf_opts("prov-ctrl-C-P6b"))
            ok6b, r6b = p6_of(pchecks(c6b, W, ref_w), c6b)
            res["controls"]["C-P6b"] = control_result("P6", ok6b, height_ratio=r6b)
        else:
            res["evidence"]["C-P6b"] = ("not applicable: Chrome doesn't shrink the templates with the print scale "
                                        "(renderer.TEMPLATES_SHRINK_WITH_SCALE is False), so there is no compensation")

        # P8: what shows in R2's bands is only the server's lines (raster), with no magenta
        r2_body = "".join(
            f"<div style='position:relative;height:9.6in;{'break-after:page;' if i < 2 else ''}'>"
            f"<div style='position:absolute;top:-0.55in;left:0;font:40px Helvetica;color:#ff00ff'>R2_TOP_{i}</div>"
            f"<div style='position:absolute;bottom:-0.55in;left:0;font:40px Helvetica;color:#ff00ff'>R2_BOTTOM_{i}</div>"
            "</div>" for i in range(3))
        r2_page = ("<!doctype html><html><head><meta charset='utf-8'></head><body style='margin:0'>" + r2_body
                   + "<div style='break-before:page'></div><p style='line-height:0;font-size:200px;color:#ff00ff;margin:0'>"
                   "\u2588\u2588\u2588</p></body></html>").encode()

        def p8_of(rec, c, ref):
            pc = pchecks(rec, c, ref)
            mag = self._raster_magenta(rec.get("pdf"), band="any")
            return pc, mag, bool(rec["outcome"] == "ok" and pc["P3"] and mag == 0)
        r2 = self.run("prov-print-R2", r2_page, pdf_opts=self._pdf_opts("prov-print-R2"))
        r2p, r2m, p8 = p8_of(r2, gp, self._reference("R2", GATE_PROVENANCE, pages_of(r2)))
        p8 = p8 and r2p["P1"] and r2p["P2"]
        res["print"]["R2"] = {**r2p, "band_magenta": r2m, "P8": p8}
        c8 = self.run("prov-ctrl-C-P8", r2_page, ablate=A(header_template=(
            renderer.header_template(GATE_PROVENANCE).replace("</div></div>",
                                                             "</div><div style='color:#ff00ff;font-size:12px;"
                                                             "-webkit-print-color-adjust:exact;print-color-adjust:exact'>"
                                                             "\u2588\u2588\u2588\u2588 MAGENTA</div></div>"))),
            pdf_opts=self._pdf_opts("prov-ctrl-C-P8"))
        c8m = self._raster_magenta(c8.get("pdf"), band="any")
        res["controls"]["C-P8"] = control_result("P8", c8m == 0 if c8m is not None else None, valid=c8m is not None,
                                                 band_magenta=c8m)
        # the opaque band is what makes P8 pass: H0 and H3 with transparent band backgrounds must fail it
        h3c = cases["H3"]
        h3rec = next(r for r in self.renders if r["name"] == "prov-layout-H3")
        for cname, c, base in (("H0", h0c, h0rec), ("H3", h3c, h3rec)):
            ab = A(header_template=renderer.header_template(c["prov"]).replace("background:#fff", "background:transparent"),
                   footer_template=renderer.footer_template(c["prov"]).replace("background:#fff", "background:transparent"))
            name = f"prov-ctrl-C-P8-transparent-{cname}"
            rec = self.run(name, c["page"], provenance=c["prov"], ablate=ab, pdf_opts=self._pdf_opts(name))
            band_ref = ref_h0 if cname == "H0" else self._reference("H3", c["prov"], pages_of(rec))
            pc, mag, ok8 = p8_of(rec, c, band_ref)
            asbuilt, amag, aok = p8_of(base, c, band_ref)
            res["controls"][f"C-P8-transparent-{cname}"] = control_result(
                "P8", ok8, valid=pc["pages"] == pages_of(base), band_magenta=mag,
                band_raster_diff={k: v for k, v in pc["band_raster_diff"].items() if v},
                opaque_run_passes_p8=aok, opaque_run_band_magenta=amag)

        # P9: no @page rule in the view's page (offline), and the check flags one; R3 is evidence only
        p9 = not any(has_page_rule(c["page"]) for c in list(cases.values()) + [B, W])
        r3_page = (b"<!doctype html><html><head><meta charset='utf-8'><style>@page{margin:0}</style></head><body>"
                   b"<p style='font:30px Helvetica'>R3_BODY</p></body></html>")
        res["controls"]["C-P9"] = control_result("P9", not has_page_rule(r3_page))
        r3 = self.run("prov-evidence-R3", r3_page, pdf_opts=self._pdf_opts("prov-evidence-R3"))
        r3p = pchecks(r3, gp, self._reference("R3", GATE_PROVENANCE, pages_of(r3)))
        res["evidence"]["R3"] = {"outcome": r3["outcome"], **{k: v for k, v in r3p.items() if k in (
            "P1", "P2", "P3", "top", "bottom", "pages", "band_raster_diff")}}
        res["print"]["P5"], res["print"]["P7"], res["print"]["P8"], res["print"]["P9"] = p5, p7, p8, p9
        p_ok = p_ok and p5 and p6 and p7 and p8 and p9

        # print controls
        other = renderer.Provenance(from_="Someone Else <other@example.test>", date="Tue, 6 Oct 2026 11:00:00 +0000",
                                    raw_sha256=h0c["prov"].raw_sha256)
        cp1 = self.run("prov-ctrl-C-P1", h0c["page"], provenance=other, pdf_opts=self._pdf_opts("prov-ctrl-C-P1"))
        res["controls"]["C-P1"] = control_result("P1", pchecks(cp1, h0c, ref_h0)["P1"])
        cp2 = self.run("prov-ctrl-C-P2", h0c["page"], provenance=h0c["prov"], ablate=A(footer_template=(
            renderer.footer_template(h0c["prov"]).replace(h0c["prov"].raw_sha256, "0" * 64).replace(
                'page <span class="pageNumber"></span> of <span class="totalPages"></span>', "page 9 of 9"))),
            pdf_opts=self._pdf_opts("prov-ctrl-C-P2"))
        res["controls"]["C-P2"] = control_result("P2", pchecks(cp2, h0c, ref_h0)["P2"])
        cp3 = self.run("prov-ctrl-C-P3", h0c["page"], provenance=h0c["prov"], ablate=A(header_template=renderer.header_template(
            h0c["prov"]).replace("</div></div>", f"</div><div style='display:block'>{SUBJECT_MARKER} H0</div></div>")),
            pdf_opts=self._pdf_opts("prov-ctrl-C-P3"))
        res["controls"]["C-P3"] = control_result("P3", pchecks(cp3, h0c, ref_h0)["P3"])
        cp4_page = edit_view(h0c["page"], in_body=f"<p style='font-size:14px'>RAW SHA-256 {h0c['prov'].raw_sha256}</p>")
        cp4 = layout_run(h0c, name="prov-ctrl-C-P4", page=cp4_page)
        res["controls"]["C-P4"] = control_result("P4", pchecks(cp4, h0c, None)["P4"])

        # layout controls, in screen and print media like the assertions: each must fail in both
        h1 = cases["H1"]
        p = h1["prefix"]

        def lay(name, page, c=h1):
            rec = layout_run(c, name=name, page=page)
            ins = rec.get("inspect") or {}
            return rec, {m: self._layout_checks(ins.get(m), ref.get(m), c["from_clean"], c["prov"].raw_sha256)
                         for m in ("screen", "print")}

        no_layer = lambda css: css.replace("position:relative;z-index:1;", "").replace(  # noqa: E731
            f".{p}-body{{position:relative;z-index:0}}", "")
        ra, la = lay("prov-ctrl-A", edit_view(h1["page"], css=no_layer))
        am = self._raster_magenta(ra.get("pdf"), header=True)
        res["controls"]["A"] = {
            "L5": control_result("L5", la["screen"]["L5"] or la["print"]["L5"]),
            "L8": control_result("L8", am == 0 if am is not None else None, valid=am is not None, magenta=am)}
        bp = ref["screen"] or {}
        hit_css = lambda css: css + (f".gate-hit{{position:absolute;top:{bp.get('y', 8)}px;left:{bp.get('x', 8)}px;"  # noqa: E731
                                     f"width:2000px;height:{max(40, int(bp.get('h', 150)))}px;background:{MAGENTA_CSS};z-index:2}}")
        _, lh = lay("prov-ctrl-A-hit", edit_view(h1["page"], css=hit_css, before_body="<div class='gate-hit'></div>"))
        res["controls"]["A-hit"] = control_result("L4", lh["screen"]["L4"] or lh["print"]["L4"])
        rule = f".{p}-hdr{{"
        for cname, assertion, css in (
                ("C-L1", "L1", lambda s: s.replace(rule, rule + "display:none;")),
                ("C-L2", "L2", lambda s: s.replace("position:relative;z-index:1;", "position:static;z-index:auto;").replace(
                    "color:#111;\nbackground:#f4f4f4;\nborder:1px solid #ccc", "color:#222;\nbackground:#fff;\nborder:2px dashed #000").replace(
                    "font:13px/1.45", "font:15px/1.45")),
                ("C-L3", "L3", lambda s: s.replace("margin:0 0 14px 0", "margin:40px 0 14px 0")),
                ("C-L6", "L6", lambda s: s + f".{p}-hdr{{border-bottom-color:#0a0}}")):
            _, lc = lay(f"prov-ctrl-{cname}", edit_view(h1["page"], css=css))
            res["controls"][cname] = control_result(assertion, lc["screen"][assertion] or lc["print"][assertion])
        raw_from = _html.escape(h1["view"].headers["From"], quote=True)

        def l7_text(text):
            text = re.sub(r'(<td class="gmcp[0-9a-f]{10}-k">From:</td><td>)[^<]*(</td>)', lambda m: m.group(1) + raw_from + m.group(2), text, count=1)
            return text.replace(f"<td>{h1['prov'].raw_sha256}</td>", "<td>" + "f" * 64 + "</td>", 1)
        _, l7 = lay("prov-ctrl-C-L7", edit_view(h1["page"], text_edit=l7_text))
        res["controls"]["C-L7"] = control_result("L7", l7["screen"]["L7"] or l7["print"]["L7"])

        # style policy (Q8), through the renderer and as a saved file opened with a file: URL
        f_html = ("<p id='gate-s2' style='color:rgb(12,34,56);font-size:20px'>S2_INLINE</p>"
                  "<p id='gate-s3' class='gate-extra' style='font-size:20px'>S3_EXTRA</p>"
                  "<p id='gate-s4' class='gate-font'>S4_FONT_FIXTURE_TEXT</p>")
        F1 = self._view_case("F1", f_html, "Provenance style F1", "Gate Fixture <sender@example.test>")
        fp = F1["prefix"]
        font_css = (f"@font-face{{font-family:gmcp-gate-font;src:url(data:font/ttf;base64,{courier_b64})}}"
                    f"#gate-s4{{font-family:gmcp-gate-font, Helvetica;font-size:30px}}")
        pages = {
            "F1": F1["page"],
            "F2": edit_view(F1["page"], after_style=f"<style>p.gate-extra{{color:{MAGENTA_CSS}}}</style>"),
            "F3": edit_view(F1["page"], css=lambda s: s + font_css),
            "C-S1": edit_view(F1["page"], csp=lambda v: re.sub(r"'sha256-[^']+'", "'sha256-" + "A" * 43 + "='", v)),
            "C-S2": edit_view(F1["page"], csp=lambda v: v.replace("; style-src-attr 'unsafe-inline'", "")),
            "C-S3": edit_view(F1["page"], after_style=f"<style>p.gate-extra{{color:{MAGENTA_CSS}}}</style>", drop_csp=True),
            "C-S4": edit_view(F1["page"], css=lambda s: s + font_css, csp=lambda v: v.replace("font-src 'none'", "font-src data:")),
        }
        style = {}
        for pname, page in pages.items():
            font = pname in ("F3", "C-S4")
            for mode in ("renderer", "file"):
                name = f"prov-style-{pname}-{mode}"
                if mode == "renderer":
                    rec = self.run(name, page, provenance=F1["prov"], inspect=self._style_probe(fp, font))
                else:
                    path = self.out / f"{name}.html"
                    path.write_bytes(page)
                    rec = self.run(name, b"", provenance=F1["prov"], inspect=self._style_probe(fp, font),
                                   ablate=A(**file_mode, navigate_url=path.as_uri()))
                ins = rec.get("inspect") or {}
                pdf = (self.out / f"{name}.pdf").read_bytes() if rec.get("pdf") else b""
                hdr = ins.get("hdr") or {}
                style[(pname, mode)] = {
                    "outcome": rec["outcome"],
                    "S1": bool(hdr) and hdr.get("bg") == "rgb(244, 244, 244)" and hdr.get("color") == "rgb(17, 17, 17)"
                    and hdr.get("btw") == "1px" and hdr.get("btc") == "rgb(204, 204, 204)" and hdr.get("font_size") == "13px"
                    and hdr.get("position") == "relative" and hdr.get("z_index") == "1",
                    "S2": ins.get("s2") == "rgb(12, 34, 56)",
                    "S3": ins.get("s3") is not None and ins.get("s3") != "rgb(255, 0, 255)",
                    "family": ins.get("s4_family"), "font": ins.get("font"), "font_settled": ins.get("font_settled"),
                    "pdf_courier": b"CourierNew" in pdf}
        s_ok = True
        for mode in ("renderer", "file"):
            f1, f2, f3 = style[("F1", mode)], style[("F2", mode)], style[("F3", mode)]
            fam = (f3["family"] or "").replace('"', "")
            s4 = (fam.startswith("gmcp-gate-font") and f3["font_settled"] and (f3["font"] or {}).get("status") != "loaded"
                  and not (f3["font"] or {}).get("load", "").startswith("resolved:1") and not (mode == "renderer" and f3["pdf_courier"]))
            row = {"S1": f1["S1"], "S2": f1["S2"], "S3": f2["S3"], "S4": s4}
            res["style"][mode] = {**row, "runs": {k[0]: v for k, v in style.items() if k[1] == mode}}
            s_ok &= all(row.values()) and f1["outcome"] == "ok"
            res["controls"][f"C-S1-{mode}"] = control_result("S1", style[("C-S1", mode)]["S1"])
            res["controls"][f"C-S2-{mode}"] = control_result("S2", style[("C-S2", mode)]["S2"])
            res["controls"][f"C-S3-{mode}"] = control_result("S3", style[("C-S3", mode)]["S3"])
            c4 = style[("C-S4", mode)]
            c4fam = (c4["family"] or "").replace('"', "")
            loaded = (c4fam.startswith("gmcp-gate-font") and (c4["font"] or {}).get("status") == "loaded"
                      and (mode != "renderer" or c4["pdf_courier"]))
            res["controls"][f"C-S4-{mode}"] = control_result("S4", not loaded, valid=bool(c4["font_settled"]),
                                                             font=c4["font"], pdf_courier=c4["pdf_courier"])
        # S5: the view's own PDF embeds no sender font; its control embeds the same font from a raw page
        s5_html = (f"<style>@font-face{{font-family:gatefont;src:url(data:font/ttf;base64,{courier_b64})}}</style>"
                   "<p style='font-family:gatefont;font-size:30px'>S5_FONT_TEXT</p>")
        s5v = self._view_case("S5", s5_html, "Provenance style S5", "Gate Fixture <sender@example.test>")
        s5 = self.run("prov-style-S5-view", s5v["page"], provenance=s5v["prov"])
        s5_pdf = (self.out / "prov-style-S5-view.pdf").read_bytes() if s5.get("pdf") else b""
        res["style"]["S5"] = s5["outcome"] == "ok" and b"CourierNew" not in s5_pdf and "S5_FONT_TEXT" in self.text(s5)
        c5 = self.run("prov-ctrl-C-S5", f"<!doctype html><html><head><meta charset='utf-8'></head><body>{s5_html}</body></html>".encode())
        c5_pdf = (self.out / "prov-ctrl-C-S5.pdf").read_bytes() if c5.get("pdf") else b""
        res["controls"]["C-S5"] = control_result("S5", b"CourierNew" not in c5_pdf, valid=c5["outcome"] == "ok")
        s_ok = s_ok and res["style"]["S5"]

        def flat(d):
            for v in d.values():
                if "assertion" in v:
                    yield v
                else:
                    yield from flat(v)
        controls = list(flat(res["controls"]))
        res["controls_pass"] = all(c["pass"] for c in controls)
        res["control_count"] = len(controls)
        res["layout_pass"], res["print_pass"], res["style_pass"] = lay_ok, p_ok, s_ok
        res["pass"] = bool(lay_ok and p_ok and s_ok and res["controls_pass"])
        self.results["provenance"] = res

    # -- resources: measurements and budget enforcement -------------------------------------------------
    def measure_resources(self, safety_mb: int):
        st = lambda **kw: self.settings(mem=safety_mb, scratch=4096, interval=kw.get("interval", 100), max_pages=50)
        cases = {}
        receipt = ("<table width='600' style='border-collapse:collapse;font:14px Helvetica'>"
                   + "".join(f"<tr><td style='border:1px solid #ccc;padding:4px'>Item {i}</td><td>${i}.00</td></tr>" for i in range(60))
                   + "</table><img src='cid:logo@m' width='120'>")
        fixtures = {
            "baseline-plain": htmlview.build_view(email_bytes("<p>Hello</p>")).page,
            "typical-receipt": htmlview.build_view(email_bytes(receipt, related=[(png(240, 80), "png", "logo@m")])).page,
            "css-heavy-20k": f"<html><body>{''.join(f'<div style=\"box-shadow:0 0 40px #000;filter:blur(2px);border-radius:9px\">r{i}</div>' for i in range(20000))}</body></html>".encode(),
            "css-deep-nesting-3k": ("<html><body>" + "<div style='padding-left:1px'>" * 3000 + "DEEP" + "</div>" * 3000 + "</body></html>").encode(),
            "text-5mb": ("<html><body><pre>" + ("lorem ipsum dolor sit amet " * 200000)[:5_000_000] + "</pre></body></html>").encode(),
            "image-decode-4000": ("<html><body><img style='width:7in' src='data:image/png;base64,"
                                  + base64.b64encode(png(4000, 4000)).decode() + "'></body></html>").encode(),
            "image-decode-8000": ("<html><body><img style='width:7in' src='data:image/png;base64,"
                                  + base64.b64encode(png(8000, 8000)).decode() + "'></body></html>").encode(),
            "image-decode-12000": ("<html><body><img style='width:7in' src='data:image/png;base64,"
                                   + base64.b64encode(png(12000, 12000)).decode() + "'></body></html>").encode(),
        }
        for name, page in fixtures.items():
            rec = self.run(f"measure-{name}", page, st=st())
            m = rec.get("metrics") or {}
            cases[name] = {"outcome": rec["outcome"], "seconds": rec["seconds"], "fixture_bytes": len(page),
                           "peak_footprint_mb": round(m.get("peak_footprint", 0) / 2**20, 1),
                           "peak_rss_mb": round(m.get("peak_rss", 0) / 2**20, 1),
                           "peak_scratch_mb": round(m.get("peak_scratch", 0) / 2**20, 2),
                           "max_processes": m.get("max_processes"), "samples": m.get("samples"),
                           "interval_ms": m.get("interval_ms")}
        # enforcement: a budget below the image-decode peak must trip, and we record overshoot and kill latency
        peak = max(cases["image-decode-12000"]["peak_footprint_mb"], cases["image-decode-8000"]["peak_footprint_mb"])
        enforce = {}
        for interval in (50, 250):
            budget = max(200, int(peak * 0.5))
            rec = self.run(f"enforce-memory-{interval}ms", fixtures["image-decode-12000"],
                           st=self.settings(mem=budget, scratch=4096, interval=interval))
            m = rec.get("metrics") or {}
            enforce[f"{interval}ms"] = {"budget_mb": budget, "outcome": rec["outcome"],
                                        "trip_at_s": m.get("trip_at"),
                                        "value_at_trip_mb": round((m.get("trip_value") or 0) / 2**20, 1),
                                        "post_trip_peak_mb": round((m.get("post_trip_peak") or 0) / 2**20, 1),
                                        "overshoot_mb": round(max(0, (m.get("post_trip_peak") or 0) - budget * 2**20) / 2**20, 1),
                                        "kill_latency_s": m.get("kill_latency"), "group_gone": m.get("group_gone")}
        scr = self.run("enforce-scratch", fixtures["typical-receipt"], st=self.settings(mem=safety_mb, scratch=1, interval=50))
        sm = scr.get("metrics") or {}
        enforce["scratch_1mb"] = {"outcome": scr["outcome"], "value_at_trip_mb": round((sm.get("trip_value") or 0) / 2**20, 2),
                                  "kill_latency_s": sm.get("kill_latency"), "group_gone": sm.get("group_gone")}
        ok = (all(v["outcome"] == "memory-budget-exceeded" and v["group_gone"] for k, v in enforce.items() if k.endswith("ms"))
              and enforce["scratch_1mb"]["outcome"] == "scratch-budget-exceeded" and enforce["scratch_1mb"]["group_gone"])
        self.results["resources"] = {"pass": ok, "safety_budget_mb_during_measurement": safety_mb,
                                     "measurements": cases, "enforcement": enforce,
                                     "host": {"machine": platform.machine(), "macos": platform.mac_ver()[0],
                                              "memory_gb": round(int(subprocess.run(["/usr/sbin/sysctl", "-n", "hw.memsize"], capture_output=True, text=True).stdout) / 2**30, 1)}}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", required=True)
    ap.add_argument("--chrome", default=None)
    ap.add_argument("--write-record", action="store_true")
    ap.add_argument("--only", default=None, help="comma-separated gate names (debugging)")
    ap.add_argument("--safety-mb", type=int, default=6144)
    args = ap.parse_args()
    out = pathlib.Path(args.out).resolve()
    out.mkdir(parents=True, exist_ok=True)
    st = config.PdfSettings(chrome_path=args.chrome)
    chrome = renderer.find_chrome(st)
    if not chrome:
        print(json.dumps({"error": "chrome-not-found"}))
        return 2
    g = Gates(out, chrome)
    names = ["scripts", "network", "local_files", "images_and_saved_html", "page_limit", "wide_content", "supervisor",
             "spawn", "process_containment", "production_path", "cleanup", "provenance", "resources"]
    if args.only:
        names = [n for n in names if n in args.only.split(",")]
    fn = {"scripts": g.gate_scripts, "network": g.gate_network, "local_files": g.gate_local_files,
          "images_and_saved_html": g.gate_images_and_saved_html, "page_limit": g.gate_page_limit,
          "supervisor": g.gate_supervisor, "spawn": g.gate_spawn, "cleanup": g.gate_cleanup,
          "wide_content": g.gate_wide_content, "production_path": g.gate_production_path,
          "process_containment": g.gate_process_containment, "provenance": g.gate_provenance,
          "resources": lambda: g.measure_resources(args.safety_mb)}
    user_tmp = subprocess.run(["/usr/bin/getconf", "DARWIN_USER_TEMP_DIR"], capture_output=True, text=True).stdout.strip()

    def chrome_tmp_entries():
        try:
            return {e for e in os.listdir(user_tmp) if "com.google.Chrome" in e}
        except OSError:
            return set()

    tmp_before = chrome_tmp_entries()
    t0 = time.time()
    for n in names:
        try:
            fn[n]()
        except Exception as e:  # noqa: BLE001
            g.results[n] = {"pass": False, "error": f"{type(e).__name__}: {e}"}
        print(json.dumps({n: g.results[n].get("pass")}), flush=True)
    created_outside = sorted(chrome_tmp_entries() - tmp_before)
    g.results["chrome_state_outside_render_dir"] = {"pass": not created_outside, "new_entries_in_user_temp": len(created_outside)}
    complete = len(names) == GATE_COUNT and len(g.results) == GATE_COUNT + 1
    all_pass = all(v.get("pass") for v in g.results.values()) and (complete or bool(args.only))
    script_sha = sha(pathlib.Path(__file__).read_bytes())
    summary = {"date": time.strftime("%Y-%m-%dT%H:%M:%S%z"), "seconds": round(time.time() - t0, 1),
               "chrome_path": chrome, "chrome_version": g.version, "render_recipe": renderer.RENDER_RECIPE,
               "view_recipe": htmlview.RECIPE_VERSION, "flags": list(renderer.FLAGS), "print_params": renderer.PRINT_PARAMS,
               "gate_script_sha256": script_sha, "renderer_sha256": sha((REPO / "renderer.py").read_bytes()),
               "htmlview_sha256": sha((REPO / "htmlview.py").read_bytes()),
               "all_pass": all_pass, "gates": {k: v.get("pass") for k, v in g.results.items()},
               "identity": renderer.chrome_identity(chrome, g.version)}
    (out / "gates.json").write_text(json.dumps({"summary": summary, "results": g.results}, indent=1, default=str))
    (out / "renders.json").write_text(json.dumps(g.renders, indent=1, default=str))
    if args.write_record and all_pass and complete:  # only a complete run may write the record
        summary["record"] = renderer.write_gate_record(summary["identity"], summary)
    print(json.dumps(summary, indent=1, default=str))
    return 0 if all_pass else 1


if __name__ == "__main__":
    sys.exit(main())
