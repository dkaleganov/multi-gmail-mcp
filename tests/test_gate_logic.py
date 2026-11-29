"""The process-containment gate's decision, on synthetic process tables (no Chrome): it leaves
out new helpers of a browser that was already running, and it must still FAIL if the
renderer ever stopped starting Chrome in its own process group (the exemption relies on it)."""
from tests import support  # noqa: F401

import importlib.util
import pathlib
import unittest

_spec = importlib.util.spec_from_file_location(
    "render_gates_under_test", pathlib.Path(__file__).resolve().parents[1] / "tools" / "render_gates.py")
rg = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(rg)

T0 = 1_800_000_000.0
RDIR = "/runtime/render-tmp/r-abc"
GATE_PID, GATE_PGID = 100, 90           # the gate process and its group (its shell leads it)
BROWSER = 200


def table(**over):
    """A normal render: the gate's shell and process, the render browser leading its own group,
    one helper, the crash handler re-parented to launchd, and your own Chrome with a helper
    that happened to start during the render."""
    procs = {
        90: (1, 90, T0 - 9000, "-zsh"),
        GATE_PID: (90, GATE_PGID, T0 - 600, "python3 tools/render_gates.py"),
        BROWSER: (GATE_PID, BROWSER, T0 + 1, f"/Applications/Google Chrome.app/Contents/MacOS/Google Chrome --user-data-dir={RDIR}/profile"),
        201: (BROWSER, BROWSER, T0 + 2, "Google Chrome Helper (Renderer) --type=renderer"),
        202: (1, 202, T0 + 2, f"chrome_crashpad_handler --database={RDIR}/crashpad --url=x"),
        300: (1, 300, T0 - 90000, "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome"),
        301: (300, 300, T0 + 3, "Google Chrome Helper (Renderer) --type=renderer"),
    }
    procs.update(over)
    return procs


def verdict(procs):
    c = rg.classify_chrome_processes(procs, T0, BROWSER, BROWSER, RDIR, GATE_PID, GATE_PGID)
    return rg.containment_ok(c), c


class ContainmentGateLogic(unittest.TestCase):
    def test_normal_render_passes_and_leaves_out_your_own_browsers_helper(self):
        ok, c = verdict(table())
        self.assertTrue(ok)
        self.assertEqual((c["excluded"], len(c["rows"]), c["browser_own_group"]), (1, 3, True))

    def test_fails_if_chrome_joins_the_gates_process_group(self):
        # the renderer stops starting Chrome in its own group: browser and helper inherit the
        # gate's group; the browser's parent (the gate) and that group's leader (its shell)
        # both predate the gate, which is exactly what the exemption looks for
        procs = table()
        procs[BROWSER] = (GATE_PID, GATE_PGID) + procs[BROWSER][2:]
        procs[201] = (BROWSER, GATE_PGID) + procs[201][2:]
        ok, c = verdict(procs)
        self.assertFalse(ok)
        self.assertFalse(c["browser_own_group"])
        self.assertEqual(c["excluded"], 1)                  # only your own browser's helper is left out

    def test_fails_if_a_process_escapes_to_a_new_group(self):
        ok, c = verdict({**table(), 400: (1, 400, T0 + 2, "Google Chrome Helper --type=utility")})
        self.assertFalse(ok)
        self.assertEqual(len(rg.outside_rows(c)), 1)

    def test_fails_if_the_crash_handler_uses_another_database(self):
        procs = table()
        procs[202] = (1, 202, T0 + 2, "chrome_crashpad_handler --database=/Users/x/Library/Application Support/Google/Chrome/Crashpad --url=x")
        ok, c = verdict(procs)
        self.assertFalse(ok)
        self.assertEqual(len(rg.bad_db_rows(c)), 1)

    def test_fails_if_the_browser_is_missing_from_the_table(self):
        procs = table()
        del procs[BROWSER]
        self.assertFalse(verdict(procs)[0])



# --- the provenance gate's decisions (GML-02), on synthetic images and texts ------------------------------
import struct  # noqa: E402
import zlib  # noqa: E402


def _png(rows, channels=4, filter_type=0, depth=8, ctype=None, interlace=0):
    """An 8-bit PNG from rows of pixel tuples, every row written with one filter type."""
    w, h = len(rows[0]), len(rows)
    ctype = ctype if ctype is not None else (6 if channels == 4 else 2)
    raw, prev = bytearray(), bytes(w * channels)
    for r in rows:
        line = bytes(v for px in r for v in px)
        out = bytearray(len(line))
        for x in range(len(line)):
            a = line[x - channels] if x >= channels else 0
            b, c = prev[x], (prev[x - channels] if x >= channels else 0)
            if filter_type == 0:
                pred = 0
            elif filter_type == 1:
                pred = a
            elif filter_type == 2:
                pred = b
            elif filter_type == 3:
                pred = (a + b) >> 1
            else:
                pa, pb, pc = abs(b - c), abs(a - c), abs(a + b - 2 * c)
                pred = a if pa <= pb and pa <= pc else b if pb <= pc else c
            out[x] = (line[x] - pred) & 255
        raw += bytes([filter_type]) + out
        prev = line

    def chunk(tag, data):
        return struct.pack(">I", len(data)) + tag + data + struct.pack(">I", zlib.crc32(tag + data) & 0xFFFFFFFF)
    ihdr = struct.pack(">IIBBBBB", w, h, depth, ctype, 0, 0, interlace)
    return b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", ihdr) + chunk(b"IDAT", zlib.compress(bytes(raw))) + chunk(b"IEND", b"")


M_, W_, K_, G_ = (255, 0, 255, 255), (255, 255, 255, 255), (0, 0, 0, 255), (204, 204, 204, 255)


class ProvenanceGateLogic(unittest.TestCase):
    def test_png_decoder_reads_every_filter_and_both_pixel_formats(self):
        rows = [[M_, W_, K_, G_], [W_, M_, G_, K_], [(10, 20, 30, 255), (200, 80, 200, 255), W_, W_]]
        for f in range(5):
            for ch in (3, 4):
                with self.subTest(filter=f, channels=ch):
                    data = _png([[px[:ch] for px in r] for r in rows], channels=ch, filter_type=f)
                    w, h, c, px = rg.decode_png(data)
                    self.assertEqual((w, h, c), (4, 3, ch))
                    self.assertEqual(px, bytes(v for r in rows for p in r for v in p[:ch]))

    def test_png_decoder_refuses_other_formats(self):
        rows = [[M_[:3]]]
        for kw in ({"depth": 16}, {"ctype": 3, "channels": 3}, {"interlace": 1}):
            with self.subTest(**kw):
                with self.assertRaises(ValueError):
                    rg.decode_png(_png(rows, **{"channels": 3, **kw}))
        with self.assertRaises(ValueError):
            rg.decode_png(b"GIF89a")

    def test_pixel_checks(self):
        img = rg.decode_png(_png([[M_, W_, K_], [G_, G_, G_], [W_, (200, 80, 200, 255), (199, 0, 255, 255)]]))
        self.assertEqual(rg.magenta_pixels(img), 2)                      # R >= 200, G <= 80, B >= 200
        self.assertEqual(rg.magenta_pixels(img, (1, 0, 3, 2)), 0)
        self.assertEqual(rg.row_match(img, 1, 0, 3), 1.0)
        self.assertAlmostEqual(rg.row_match(img, 0, 0, 3), 0.0)
        self.assertEqual(rg.ink_pixels(img), 1)
        other = rg.decode_png(_png([[M_, W_, K_], [G_, G_, (220, 220, 220, 255)], [W_, W_, W_]]))
        self.assertEqual(rg.raster_diff(img, img), 0)
        self.assertEqual(rg.raster_diff(img, other), 2)                   # tolerance 24 per channel
        self.assertEqual(rg.raster_diff(img, rg.decode_png(_png([[W_]]))), -1)

    def test_band_lines_keep_boundaries_and_collapse_whitespace(self):
        lines = [{"text": "From:  Gate\u00a0\tSender  "}, {"text": "Date: x\ny"}, {"text": "   "}]
        self.assertEqual(rg.band_lines(lines), ["From: Gate Sender", "Date: x", "y"])

    def test_header_lines_rule(self):
        f, d = "Gate Sender <s@example.test>", "Mon, 05 Oct 2026 10:00:00 +0000"
        forms = rg.from_forms("", f)
        line = lambda y, text, size=6.0: {"y": y, "size": size, "text": text}  # noqa: E731
        ok = [line(771.8, f"From: {f}"), line(764.3, f"Date: {d}")]
        self.assertTrue(rg.header_lines_ok(ok, forms, f"Date: {d}"))
        self.assertTrue(rg.header_lines_ok(ok + [line(760, "RAISED", 45)], forms, f"Date: {d}"))   # other text allowed
        self.assertFalse(rg.header_lines_ok([line(771.8, f"Date: {d}"), line(764.3, f"From: {f}")], forms, f"Date: {d}"))
        self.assertFalse(rg.header_lines_ok(ok + [line(780, f"From: {f}")], forms, f"Date: {d}"))       # once
        self.assertFalse(rg.header_lines_ok([line(771.8, f"From: {f}x"), line(764.3, f"Date: {d}")], forms, f"Date: {d}"))
        self.assertFalse(rg.header_lines_ok([line(771.8, f"From: {f}")], forms, f"Date: {d}"))
        long_from = "L" * 400
        page_text = f"From: {'L' * 40}\u2026\nDate: {d}"
        clipped = rg.from_forms(page_text, long_from)
        self.assertIn(f"From: {'L' * 160}", clipped)
        self.assertIn(f"From: {'L' * 40}\u2026", clipped)
        self.assertEqual(rg.from_forms(f"From: {'L' * 39}\u2026", long_from), [f"From: {'L' * 160}"])
        self.assertEqual(rg.from_forms(f"From: {'X' * 50}\u2026", long_from), [f"From: {'L' * 160}"])

    def test_footer_lines_rule(self):
        s = "ab" * 32
        line = lambda y, text: {"y": y, "size": 6.0, "text": text}  # noqa: E731
        self.assertTrue(rg.footer_lines_ok([line(27, f"RAW SHA-256 {s}"), line(19, "page 1 of 15")], s, 1, 15))
        self.assertFalse(rg.footer_lines_ok([line(27, f"RAW SHA-256 {s}"), line(19, "page 11 of 15")], s, 1, 15))
        self.assertFalse(rg.footer_lines_ok([line(19, f"RAW SHA-256 {s}"), line(27, "page 1 of 15")], s, 1, 15))
        self.assertFalse(rg.footer_lines_ok([line(27, f"RAW SHA-256 {'0' * 64}"), line(19, "page 9 of 9")], s, 9, 9))
        self.assertFalse(rg.footer_lines_ok([line(30, f"RAW SHA-256 {s}"), line(27, f"RAW SHA-256 {s}"),
                                             line(19, "page 1 of 2")], s, 1, 2))

    def test_text_layer_reader(self):
        cmap = (b"/CIDInit /ProcSet findresource begin begincmap\n1 begincodespacerange <0000> <FFFF> endcodespacerange\n"
                b"1 beginbfchar\n<0041> <0046>\nendbfchar\n1 beginbfrange\n<0042> <0043> <0072>\nendbfrange\n"
                b"endcmap end end\n")
        content = (b"q .5 0 0 .5 0 0 cm BT /F1 12 Tf 1 0 0 1 100 1560 Tm <00410042> Tj ET Q\n"
                   b"BT /F1 6 Tf 1 0 0 1 10 20 Tm [<0041> -300 <0042>] TJ 0 -8 Td <0043> Tj ET\n/X1 Do\n")
        form = b"BT /F1 4 Tf 1 0 0 1 5 5 Tm <0041> Tj ET"
        z = zlib.compress(content)
        objs = [b"<</Type /Catalog /Pages 2 0 R>>", b"<</Type /Pages /Count 1 /Kids [3 0 R]>>",
                b"<</Type /Page /Resources <</Font <</F1 4 0 R>> /XObject <</X1 7 0 R>>>> /Contents 5 0 R>>",
                b"<</Type /Font /Subtype /Type0 /ToUnicode 6 0 R>>",
                b"<</Length %d /Filter /FlateDecode>>\nstream\n" % len(z) + z + b"\nendstream",
                b"<</Length %d>>\nstream\n" % len(cmap) + cmap + b"\nendstream",
                b"<</Type /XObject /Subtype /Form /Matrix [1 0 0 1 0 10] /Resources <</Font <</F1 4 0 R>>>> /Length %d>>"
                b"\nstream\n" % len(form) + form + b"\nendstream"]
        pdf = b"%PDF-1.4\n" + b"".join(b"%d 0 obj\n" % (i + 1) + o + b"\nendobj\n" for i, o in enumerate(objs)) + b"%%EOF\n"
        runs = rg.pdf_text_runs(pdf)
        self.assertEqual(len(runs), 1)
        got = [(round(r["x"], 2), round(r["y"], 2), r["size"], r["text"]) for r in runs[0]]
        self.assertEqual(got, [(50.0, 780.0, 6.0, "Fr"), (10.0, 20.0, 6.0, "F r"), (10.0, 12.0, 6.0, "s"),
                               (5.0, 15.0, 4.0, "F")])
        lines = rg.run_lines(runs[0], 0, 100)
        self.assertEqual([(ln["y"], ln["text"]) for ln in lines], [(20.0, "F r"), (15.0, "F"), (12.0, "s")])
        self.assertEqual([ln["text"] for ln in rg.run_lines(runs[0], 700, 800)], ["Fr"])

    def test_body_template_lines_outside_the_header_block(self):
        tl = rg.template_lines("A <a@x.test>", "D", "c" * 64, 2)
        middle = [{"text": "From: A <a@x.test>", "x": 50, "y": 700, "w": 100, "h": 10},
                  {"text": "RAW SHA-256 " + "c" * 64, "x": 50, "y": 300, "w": 300, "h": 10}]
        self.assertEqual(rg.body_has_template_line(middle, tl, exclude=(40, 690, 400, 720)), ["RAW SHA-256 " + "c" * 64])
        self.assertEqual(len(rg.body_has_template_line(middle, tl)), 2)

    def test_page_rule_detector(self):
        self.assertTrue(rg.has_page_rule(b"<style>@page{margin:0}</style>"))
        self.assertTrue(rg.has_page_rule(b"<STYLE media=print>p{} @PAGE :first{}</STYLE>"))
        self.assertFalse(rg.has_page_rule(b"<style>p{}</style><p>@page in text</p>"))

    def test_a_control_whose_assertion_passes_fails_the_gate(self):
        self.assertTrue(rg.control_result("L5", False)["pass"])
        self.assertFalse(rg.control_result("L5", True)["pass"])
        self.assertFalse(rg.control_result("L5", False, valid=False)["pass"])
        self.assertFalse(rg.control_result("L5", None)["pass"])

    def test_print_rectangle_mapping(self):
        x0, y0, x1, y1 = rg.pdf_rect(8, 8, 723, 150, 1.0)
        self.assertAlmostEqual(x0, (0.4 + 8 / 96) * 72)
        self.assertAlmostEqual(y1, 792 - (0.6 + 8 / 96) * 72)
        self.assertAlmostEqual(x1 - x0, 723 / 96 * 72)
        self.assertAlmostEqual(y1 - y0, 150 / 96 * 72)
        self.assertAlmostEqual(rg.pdf_rect(8, 8, 100, 100, 0.5)[2] - rg.pdf_rect(8, 8, 100, 100, 0.5)[0], 37.5)

    def test_view_edits_recompute_the_style_hash(self):
        import htmlview
        page = htmlview.build_view(rg.provenance_email("<p>x</p>", "s", "A <a@example.test>")).page
        edited = rg.edit_view(page, css=lambda s: s + "p{color:red}", in_body="<p>IN</p>", before_body="<i>B</i>")
        text = edited.decode()
        sheet = text[text.index("<style>") + 7:text.index("</style>")]
        self.assertTrue(sheet.endswith("p{color:red}"))
        self.assertIn(htmlview.style_hash(sheet), text)
        self.assertIn('-body"><p>IN</p>', text)
        self.assertIn('<i>B</i><div class="gmcp', text)
        self.assertNotIn("Content-Security-Policy", rg.edit_view(page, drop_csp=True).decode())

    def test_fixture_shapes_and_gate_count(self):
        self.assertEqual(rg.GATE_COUNT, 13)
        h0 = rg.hostile_html("H0")
        for case, html in rg.CASES.items():
            self.assertIn("#ff00ff", html)
            self.assertIn(html, h0)
        self.assertIn("<div style='width:600px;overflow:hidden'>" + rg.CASES["H2"], h0)
        self.assertIn("<div style='width:600px;overflow:hidden'>" + rg.CASES["H4"], h0)
        self.assertIn("\u202e", rg.HOSTILE_FROM)
        self.assertIn("\u2066", rg.HOSTILE_FROM)


class NetworkVerdictLogic(unittest.TestCase):
    """The network gate names each path it requires as blocked, and an ablation run that ends with
    its page session gone proves nothing."""
    P = "http://127.0.0.1:1/"

    def runs(self, **over):
        paths = list(rg.NETWORK_PATHS)
        r = {
            "network-control": {"outcome": "render-not-ready", "listener_connections": 13, "listener_requests": sorted(paths)},
            "network-intercept-only": {"outcome": "render-not-ready", "listener_connections": 1, "listener_requests": [],
                                       "blocked_requests": [self.P + x for x in paths + ["img-tls"]]},
            "network-proxy-only": {"outcome": "render-not-ready", "listener_connections": 0, "listener_requests": []},
            "network-resolver-only": {"outcome": "render-not-ready", "listener_connections": 0, "listener_requests": []},
            "network-csp-only": {"outcome": "render-not-ready", "listener_connections": 1, "listener_requests": []},
            "network-full-pipeline": {"outcome": "ok", "listener_connections": 0, "listener_requests": []},
        }
        for name, fields in over.items():
            r[name.replace("_", "-")].update(fields)
        return paths, r

    def test_a_complete_run_passes(self):
        v = rg.network_verdict(*self.runs())
        self.assertTrue(v["pass"], v)
        self.assertEqual(v["paths_not_intercepted"], [])

    def test_a_request_outside_the_list_cannot_stand_in_for_a_missing_path(self):
        paths = list(rg.NETWORK_PATHS)
        blocked = [self.P + x for x in paths if x != "object"] + [self.P + "img-tls"]
        self.assertEqual(len(blocked), len(paths))           # the old count check would pass
        v = rg.network_verdict(*self.runs(network_intercept_only={"blocked_requests": blocked}))
        self.assertFalse(v["pass"])
        self.assertEqual(v["paths_not_intercepted"], ["object"])

    def test_an_ablation_that_loses_its_page_session_fails(self):
        for name in ("network_control", "network_intercept_only", "network_csp_only", "network_proxy_only"):
            with self.subTest(name):
                v = rg.network_verdict(*self.runs(**{name: {"outcome": "renderer-crashed"}}))
                self.assertFalse(v["pass"])
                self.assertEqual(v["ablations_ended_early"], [name.replace("_", "-")])

    def test_a_request_reaching_the_listener_fails(self):
        v = rg.network_verdict(*self.runs(network_intercept_only={"listener_requests": ["object"]}))
        self.assertFalse(v["pass"])
        v = rg.network_verdict(*self.runs(network_control={"listener_requests": sorted(set(rg.NETWORK_PATHS) - {"font"})}))
        self.assertFalse(v["pass"])
        self.assertEqual(v["paths_the_control_missed"], ["font"])


if __name__ == "__main__":
    unittest.main()
