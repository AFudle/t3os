"""Run find.sh with simulated Tailscale peers, routes and SSH host keys."""
import os
import subprocess
import tempfile
import unittest
from pathlib import Path

STICK = Path(__file__).resolve().parents[1] / "stick"

MOCKS = {
    "uname": 'echo "$SYSTEM"',
    "tailscale": """echo '{"Peer":{"a":{"Online":true,"HostName":"box","TailscaleIPs":["198.51.100.8"]}}}'""",
    # Linux asks ip for the route. A Mac asks route for the interface and ipconfig for its address.
    "ip": """[ "$ROUTE" = yes ] || exit 2
if [ "$3" = show ]; then
  [ -n "$LINK_ROUTES" ] && printf '%s\\n' "$LINK_ROUTES"
else
  echo "${DEFAULT_ROUTE:-1.1.1.1 via 192.0.2.1 dev eth0 src 192.0.2.2}"
fi""",
    "route": '[ "$ROUTE" = yes ] || exit 1\necho "  interface: en7"',
    "ipconfig": '[ "$2" = en7 ] || exit 1\necho 192.0.2.2',
    "ssh-keyscan": 'cat >"$T3OS_HOME/asked"\necho "${FOUND_IP:-198.51.100.8} ssh-ed25519 $KEY"',
}


class FindTests(unittest.TestCase):
    def find(self, system, route="yes", key="MATCH", link_routes="192.0.2.0/24 dev eth0 proto kernel src 192.0.2.2",
             default_route="", found_ip="", args=()):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        tmp = Path(folder.name)
        (tmp / "bin").mkdir()
        for name, body in MOCKS.items():
            (tmp / "bin" / name).write_text("#!/bin/sh\n" + body + "\n")
            (tmp / "bin" / name).chmod(0o755)
        (tmp / "ssh_host_ed25519_key.pub").write_text("ssh-ed25519 MATCH\n")
        env = dict(HOME=str(tmp), T3OS_HOME=str(tmp), PATH=f"{tmp}/bin:{os.environ['PATH']}",
                   SYSTEM=system, ROUTE=route, KEY=key, LINK_ROUTES=link_routes,
                   DEFAULT_ROUTE=default_route, FOUND_IP=found_ip)
        result = subprocess.run(["bash", str(STICK / "find.sh"), *args], env=env, capture_output=True, text=True)
        asked = (tmp / "asked").read_text().split() if (tmp / "asked").exists() else None
        return result, asked

    def test_finds_a_tailscale_peer_and_scans_the_lan(self):
        for system in ("Linux", "Darwin"):
            with self.subTest(system):
                result, asked = self.find(system)
                self.assertEqual((result.returncode, result.stdout), (0, "198.51.100.8 tailscale box\n"))
                self.assertEqual(len(asked), 254)
                self.assertIn("192.0.2.1", asked)
                self.assertNotIn("192.0.2.2", asked)

    def test_finds_a_tailscale_peer_without_a_route(self):
        for system in ("Linux", "Darwin"):
            with self.subTest(system):
                result, asked = self.find(system, route="no")
                self.assertEqual((result.returncode, result.stdout), (0, "198.51.100.8 tailscale box\n"))
                self.assertEqual(asked, ["198.51.100.8"])

    def test_rejects_another_host_key_without_a_route(self):
        result, asked = self.find("Linux", route="no", key="OTHER")
        self.assertEqual((result.returncode, result.stdout), (1, ""))
        self.assertEqual(asked, ["198.51.100.8"])
        self.assertIn("no t3os box yet", result.stderr)

    def test_scans_lan_when_full_tunnel_vpn_owns_default_route(self):
        link_routes = "\n".join([
            "192.0.2.0/24 dev lan proto kernel src 192.0.2.10",
            "198.51.100.0/24 dev docker0 proto kernel src 198.51.100.1 linkdown",
            "203.0.113.5 dev tun0 proto kernel src 203.0.113.6",
            "169.254.0.0/16 dev lan src 169.254.1.2",
        ])
        result, asked = self.find(
            "Linux",
            link_routes=link_routes,
            default_route="1.1.1.1 dev vpn table 51820 src 203.0.113.2 uid 0",
            found_ip="192.0.2.50",
            args=("--lan",),
        )
        self.assertEqual((result.returncode, result.stdout), (0, "192.0.2.50 lan\n"))
        self.assertEqual(len(asked), 253)
        self.assertIn("192.0.2.50", asked)
        self.assertNotIn("192.0.2.10", asked)
        self.assertNotIn("203.0.113.1", asked)
        self.assertNotIn("198.51.100.2", asked)
        self.assertNotIn("169.254.1.1", asked)

    def test_falls_back_to_default_route_when_no_link_routes(self):
        result, asked = self.find(
            "Linux",
            link_routes="",
            default_route="1.1.1.1 via 192.0.2.1 dev eth0 src 192.0.2.2",
        )
        self.assertEqual((result.returncode, result.stdout), (0, "198.51.100.8 tailscale box\n"))
        self.assertEqual(len(asked), 254)
        self.assertIn("192.0.2.1", asked)
        self.assertNotIn("192.0.2.2", asked)

    def test_scans_multiple_lan_subnets_and_excludes_all_own_addresses(self):
        link_routes = "\n".join([
            "192.0.2.0/24 dev eth0 proto kernel src 192.0.2.10",
            "192.0.2.0/24 dev wlan0 proto kernel src 192.0.2.20",
            "198.51.100.0/24 dev eth1 proto kernel src 198.51.100.5",
        ])
        result, asked = self.find(
            "Linux",
            link_routes=link_routes,
            found_ip="198.51.100.50",
            args=("--lan",),
        )
        self.assertEqual((result.returncode, result.stdout), (0, "198.51.100.50 lan\n"))
        self.assertEqual(len(asked), 252 + 253)
        self.assertIn("192.0.2.50", asked)
        self.assertIn("198.51.100.50", asked)
        self.assertNotIn("192.0.2.10", asked)
        self.assertNotIn("192.0.2.20", asked)
        self.assertNotIn("198.51.100.5", asked)


if __name__ == "__main__":
    unittest.main()
