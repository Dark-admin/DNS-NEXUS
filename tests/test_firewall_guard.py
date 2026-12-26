"""El plazo se prueba con un temporizador simulado, sin tocar la red del host."""
import os
from pathlib import Path
import subprocess
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[1]
PRELUDE = r"""
source <(sed '/^COMMAND=/,$d' nexo-dns.sh)
dir="$LAB/firewall.abc12345"
mkdir "$dir"
FW_GUARD="$LAB/pending"
FW_SECONDS=60
echo previous > "$dir/rollback.nft"
echo previous > "$LAB/live"
echo trial > "$dir/candidate.nft"
fw_guard_now() {
    if [[ "$TEST" == expired && -f "$dir/persisting" ]]; then echo 1061; else echo 1000; fi
}
systemd-run() {
    [[ "$*" == *"--on-boot=1060s"* && "$*" == *"/return.sh"* ]] || return 1
    [[ "$TEST" != timer ]]
}
systemctl() {
    [[ "$1" != is-active || "$TEST" != inactive ]]
}
dns_healthy() { [[ "$TEST" != unhealthy ]]; }
nft() {
    if [[ "$1" == -f ]]; then
        if [[ "$2" == */candidate.nft ]]; then
            test "$(readlink "$FW_GUARD")" = "$dir" || exit 90
            echo applied >> "$LAB/events"
        fi
        cat "$2" > "$LAB/live"
    elif [[ "$TEST" == drift && -s "$dir/applied" ]]; then
        echo drift
    else
        cat "$LAB/live"
    fi
}
fw_persist() { echo persist >> "$LAB/events"; [[ "$TEST" != persist ]]; }
fw_restore_snapshot() { echo restore >> "$LAB/events"; nft -f "$1/rollback.nft"; }
"""


class FirewallGuardTests(unittest.TestCase):
    def exercise(self, mode, answer="CONFIRMAR abc12345", extra='fw_guarded_apply "$dir"'):
        with tempfile.TemporaryDirectory() as lab:
            result = subprocess.run(
                ["bash", "-c", PRELUDE + extra], cwd=ROOT,
                env=dict(os.environ, TERM="xterm", LAB=lab, TEST=mode),
                text=True, capture_output=True, input=answer + "\n" if answer else "",
                timeout=8)
            root = Path(lab)
            self.assertFalse(os.path.lexists(root / "pending"), result.stderr)
            events = root / "events"
            return (result.returncode, (root / "live").read_text().strip(),
                    events.read_text().splitlines() if events.exists() else [])

    def test_timer_or_activation_failure_never_loads_rules(self):
        for mode in ("timer", "inactive"):
            with self.subTest(mode=mode):
                self.assertEqual(self.exercise(mode), (1, "previous", []))

    def test_eof_or_wrong_code_returns_without_persistence(self):
        for answer in ("", "y", "CONFIRMAR abc12346"):
            with self.subTest(answer=answer):
                self.assertEqual(self.exercise("normal", answer), (1, "previous", ["applied"]))

    def test_dns_failure_and_live_drift_cancel(self):
        for mode in ("unhealthy", "drift"):
            with self.subTest(mode=mode):
                self.assertEqual(self.exercise(mode), (1, "previous", ["applied"]))

    def test_failed_persistence_restores_files_and_rules(self):
        for mode in ("persist", "expired"):
            with self.subTest(mode=mode):
                self.assertEqual(self.exercise(mode),
                                 (1, "previous", ["applied", "persist", "restore"]))

    def test_success_and_stale_timer_are_idempotent(self):
        self.assertEqual(self.exercise("normal", extra=r"""
fw_guarded_apply "$dir" && fw_guard_restore "$dir" && grep -qx accepted "$dir/result"
"""), (0, "trial", ["applied", "persist"]))

    def test_late_confirmation_is_rejected(self):
        self.assertEqual(self.exercise("normal", extra=r"""
fw_guard_arm "$dir" nexo-fw-abc12345 1060 || exit 3
if fw_guard_confirm "$dir" nexo-fw-abc12345 0; then exit 4; fi
fw_guard_restore "$dir" && fw_guard_restore "$dir"
"""), (0, "previous", ["applied"]))

    def test_invalid_timeout_is_rejected_before_privilege_check(self):
        for value in ("0", "059", "59", "901", "-1", "x", "1+59"):
            result = subprocess.run(["bash", "nexo-dns.sh", "firewall", "--timeout", value],
                                    cwd=ROOT, text=True, capture_output=True, timeout=5)
            self.assertEqual(result.returncode, 2, value)
