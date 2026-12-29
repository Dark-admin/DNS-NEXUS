import os
from pathlib import Path
import re
import subprocess
import tempfile
import unittest
from platform_support import requires_linux


ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "nexo-dns.sh"


def declared_version():
    declarations = re.findall(r'^NEXO_VERSION="([^"]*)"$', SCRIPT.read_text(encoding="utf-8"), re.M)
    component = r"(?:0|[1-9][0-9]*)"
    if len(declarations) != 1 or not re.fullmatch(rf"{component}\.{component}\.{component}", declarations[0]):
        raise ValueError("Se espera una única NEXO_VERSION en formato X.Y.Z")
    return declarations[0]


class TuiBrandTests(unittest.TestCase):
    def test_option_14_requires_confirmation_before_either_restart(self):
        # Mantener el despacho real, simulando terminal, dibujo y servicios.
        code = r'''
source <(sed -e '/^COMMAND=/,$d' -e 's/if \[\[ ! -t 0 \]\]; then/if false; then/' nexo-dns.sh)
load_conf() { :; }; detect_os() { :; }; detect_platform() { :; }
elegir_layout() { :; }; clear_screen() { :; }; draw_brand_header() { :; }
btop() { :; }; bsep() { :; }; brow() { :; }; bbot() { :; }
menu_items() { :; }; sec() { :; }; mi() { :; }; service_badge() { :; }
sleep() { :; }; pause() { :; }
ENGINE=adguard; IS_VPS=0; BOXW=60; PLATFORM=test; LISTEN_IP=127.0.0.1
systemctl() { if [[ "$1" == restart ]]; then echo "$2" >&2; fi; return 0; }
panel
'''
        for answer, expected in (("", []), ("n", []), ("s", ["unbound", "AdGuardHome"])):
            with self.subTest(answer=answer):
                result = subprocess.run(["bash", "-c", code], cwd=ROOT, text=True,
                                        input=f"14\n{answer}\n0\n", timeout=15, capture_output=True)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(result.stderr.splitlines(), expected)
                self.assertIn("interrumpe", result.stdout)

    def test_version_matches_candidate_and_runs_standalone(self):
        version = declared_version()
        changelog = (ROOT / "CHANGELOG.md").read_text(encoding="utf-8")
        candidate = next(line for line in changelog.splitlines() if line.startswith("## "))
        self.assertEqual(candidate.split()[1], version)
        with tempfile.TemporaryDirectory() as directory:
            standalone = Path(directory) / "nexo-dns.sh"
            standalone.write_bytes(SCRIPT.read_bytes())
            for flag in ("-v", "--version"):
                with self.subTest(flag=flag):
                    result = subprocess.run(
                        ["bash", standalone.name, flag], cwd=directory,
                        capture_output=True, text=True, timeout=30, check=True,
                    )
                    self.assertEqual(result.stdout, f"nexo-dns {version}\n")

    def assert_banner_version(self, output):
        self.assertEqual(re.findall(r"nexo-dns v([^\s│]+)", output), [declared_version()])

    def banner(self, engine, layout):
        env = os.environ.copy()
        env.update({
            "NO_COLOR": "1",
            "TERM": "xterm",
            "NEXO_ENGINE": engine,
            "NEXO_LOGO": layout,
            "LC_ALL": "C.UTF-8",
        })
        return subprocess.run(
            ["bash", str(SCRIPT), "banner"],
            cwd=str(ROOT), env=env, capture_output=True, text=True,
            # 30 s: en Windows/MSYS el arranque de bash y el dibujo del logo
            # grande pueden pasar de 10 s; la aserción no cambia, solo la espera.
            timeout=30, check=False,
        )

    def assert_box_is_aligned(self, output):
        rows = [line for line in output.splitlines()
                if len(line) >= 3 and line[2] in "╭│╰"]
        self.assertGreater(len(rows), 4)
        self.assertEqual(1, len({len(line) for line in rows}), output)

    def test_pihole_and_adguard_have_distinct_branding(self):
        pihole = self.banner("pihole", "mini")
        adguard = self.banner("adguard", "mini")
        self.assertEqual(0, pihole.returncode, pihole.stderr)
        self.assertEqual(0, adguard.returncode, adguard.stderr)
        self.assertIn("Pi-hole • Unbound • Tailscale", pihole.stdout)
        self.assertIn("AdGuard Home • Unbound • Tailscale", adguard.stdout)
        self.assert_banner_version(pihole.stdout)
        self.assert_banner_version(adguard.stdout)
        self.assertNotEqual(pihole.stdout, adguard.stdout)
        self.assert_box_is_aligned(pihole.stdout)
        self.assert_box_is_aligned(adguard.stdout)

    def test_all_layouts_keep_the_frame_aligned(self):
        for layout in ("grande", "mini", "no"):
            with self.subTest(layout=layout):
                result = self.banner("adguard", layout)
                self.assertEqual(0, result.returncode, result.stderr)
                self.assert_banner_version(result.stdout)
                self.assert_box_is_aligned(result.stdout)

    def test_invalid_engine_override_is_rejected(self):
        result = self.banner("otro", "mini")
        self.assertNotEqual(0, result.returncode)
        self.assertIn("NEXO_ENGINE debe ser pihole o adguard", result.stdout)

    def test_responsive_breakpoints_protect_menu_columns(self):
        shell = r"""
source <(sed '/^COMMAND=/,$d' nexo-dns.sh)
term_dim() {
  if [[ "$1" == cols ]]; then printf '%s' "$TEST_COLS";
  else printf '%s' "$TEST_LINES"; fi
}
elegir_layout
printf '%s|%s|%s\n' "$BOXW" "$MENU_COLS" "$LAYOUT"
"""
        cases = (
            (39, 60, "33|1|texto"),
            (40, 60, "34|1|mini"),
            (67, 60, "61|1|mini"),
            (68, 60, "62|2|grande"),
        )
        for cols, lines, expected in cases:
            with self.subTest(cols=cols, lines=lines):
                env = os.environ.copy()
                env.update({"NO_COLOR": "1", "TERM": "xterm",
                            "TEST_COLS": str(cols), "TEST_LINES": str(lines)})
                result = subprocess.run(
                    ["bash", "-c", shell], cwd=str(ROOT), env=env,
                    capture_output=True, text=True, timeout=10, check=False,
                )
                self.assertEqual(0, result.returncode, result.stderr)
                self.assertEqual(expected, result.stdout.strip())

    def test_remote_installers_are_never_piped_to_a_shell(self):
        source = SCRIPT.read_text(encoding="utf-8")
        self.assertIsNone(
            re.search(r"^[^#\n]*\bcurl\b[^\n]*\|\s*(?:ba)?sh\b", source, re.M),
            "Descarga el instalador a un temporal, valídalo y luego ejecútalo",
        )

    @requires_linux
    def test_menu_shortcuts_work_without_the_extracted_script(self):
        with tempfile.TemporaryDirectory() as directory:
            env = dict(os.environ, TEST_BIN=directory)
            result = subprocess.run(
                ["bash", "-c", r'''
set -e
source <(sed '/^COMMAND=/,$d' nexo-dns.sh)
cp nexo-dns.sh "$TEST_BIN/original.sh"
install_menu_shortcuts "$TEST_BIN" "$TEST_BIN/original.sh"
install_menu_shortcuts "$TEST_BIN" "$TEST_BIN/original.sh"
rm "$TEST_BIN/original.sh"
cd /tmp
"$TEST_BIN/menu" --version
"$TEST_BIN/menú" --version
'''], cwd=ROOT, env=env, capture_output=True, text=True, timeout=10,
            )
            self.assertEqual(0, result.returncode, result.stdout + result.stderr)
            expected_version = f"nexo-dns {declared_version()}"
            self.assertEqual(2, result.stdout.splitlines().count(expected_version))
            self.assertEqual("menu", os.readlink(Path(directory) / "menú"))

    def test_menu_installation_preserves_an_unrelated_command(self):
        with tempfile.TemporaryDirectory() as directory:
            env = dict(os.environ, TEST_BIN=directory)
            existing = Path(directory) / "menú"
            existing.write_text("otro programa\n", encoding="utf-8")
            result = subprocess.run(
                ["bash", "-c", r'''
source <(sed '/^COMMAND=/,$d' nexo-dns.sh)
install_menu_shortcuts "$TEST_BIN" nexo-dns.sh
'''], cwd=ROOT, env=env, capture_output=True, text=True, timeout=10,
            )
            self.assertNotEqual(0, result.returncode, result.stdout)
            self.assertIn("Ya existe un comando ajeno a Nexo DNS", result.stdout)
            self.assertEqual("otro programa\n", existing.read_text(encoding="utf-8"))
            self.assertFalse((Path(directory) / "menu").exists())

    def test_menu_installation_leaves_no_partial_copy_if_alias_fails(self):
        with tempfile.TemporaryDirectory() as directory:
            env = dict(os.environ, TEST_BIN=directory)
            result = subprocess.run(
                ["bash", "-c", r'''
source <(sed '/^COMMAND=/,$d' nexo-dns.sh)
ln() { return 1; }
install_menu_shortcuts "$TEST_BIN" nexo-dns.sh
'''], cwd=ROOT, env=env, capture_output=True, text=True, timeout=10,
            )
            self.assertNotEqual(0, result.returncode, result.stdout)
            self.assertEqual([], list(Path(directory).iterdir()))


if __name__ == "__main__":
    unittest.main()
