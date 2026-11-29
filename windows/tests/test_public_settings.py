"""The GitHub recovery profile contains only existing non-secret user choices."""
import json
from pathlib import Path
import unittest


SETTINGS = Path(__file__).resolve().parents[2] / "settings" / "internet-settings.json"
ROUTES = {
    "direct-auto", "direct-hysteria2", "direct-vless",
    "warp-auto", "warp-hysteria2", "warp-vless",
}


class PublicSettingsTests(unittest.TestCase):
    def test_public_profile_has_only_approved_nonsecret_fields(self):
        raw = SETTINGS.read_bytes()
        self.assertLessEqual(len(raw), 65536)
        data = json.loads(raw)
        self.assertEqual(set(data), {
            "schema", "desktop", "wsl", "tun", "contains_secrets", "note",
        })
        self.assertEqual(data["schema"], "internet-settings-v2")
        self.assertIs(data["contains_secrets"], False)
        self.assertIn(data["desktop"], ROUTES)
        self.assertIn(data["wsl"], ROUTES)
        tun = data["tun"]
        self.assertEqual(set(tun), {
            "schema", "managed_tun", "selected_apps", "applications",
        })
        self.assertEqual(tun["schema"], "internet-tun-v1")
        self.assertIs(type(tun["managed_tun"]), bool)
        self.assertIs(type(tun["selected_apps"]), bool)
        apps = tun["applications"]
        self.assertLessEqual(len(apps), 32)
        self.assertEqual(len(set(apps)), len(apps))
        for app in apps:
            self.assertEqual(app, app.lower())
            self.assertLessEqual(len(app), 260)
            self.assertNotIn("..", app)
            self.assertRegex(app, r"^[a-z]:\\(?:[^\\/]+\\)+[^\\/]+\.exe$|^[a-z0-9._-]+\.exe$")
        # The test intentionally does not print the user's executable paths.


if __name__ == "__main__":
    unittest.main()
