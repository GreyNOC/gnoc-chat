#!/usr/bin/env python3
"""The window's update line (gnoc_gui.update_status / update_install), QAQC 2026-12-14.

Two things the first version got wrong:
  - it refreshed the release check even when /privacy had updates off (the launcher's own check honours it);
  - it reported "Updated ... restart gnoc" whenever the updater exited 0, which is also what a .deb install does
    after it only downloads the package and prints "Install it with: sudo apt install ...".
"""
import sys
import time
import types
import unittest
from unittest import mock

import gnoc_gui as GUI


def fake_updater(version="2026.12.1", latest="2026.12.2", last=None, rc=0, output="", after=None):
    """A stand-in for gnoc_update with the same surface the window uses. `after` is the VERSION it reports once
    update() has run (the .deb case, where apt replaces the app in place)."""
    m = types.ModuleType("gnoc_update")
    box = {"version": version}
    m.installed_version = lambda: box["version"]
    m._read_state = lambda: {"latest": latest, "checked_at": time.time()}
    m.newer = lambda a, b: bool(a and b and a != b)
    m._LAST_INSTALLED = [last]

    def update(args, quiet=False, restart=True):
        if output:
            print(output)
        if after is not None:
            box["version"] = after
        return rc

    m.update = update
    return m


class UpdateLine(unittest.TestCase):
    def setUp(self):
        with GUI._UPD_LOCK:
            GUI._UPD.update(busy=False, result="", error="")

    def tearDown(self):
        with GUI._UPD_LOCK:
            GUI._UPD.update(busy=False, result="", error="")

    def _wait(self):
        for _ in range(200):
            with GUI._UPD_LOCK:
                if not GUI._UPD["busy"]:
                    return
            time.sleep(0.01)
        self.fail("the update thread did not finish")

    def test_a_newer_signed_release_is_offered(self):
        with mock.patch.dict(sys.modules, {"gnoc_update": fake_updater()}):
            st = GUI.update_status()
        self.assertTrue(st["supported"])
        self.assertTrue(st["available"])
        self.assertEqual(st["latest"], "2026.12.2")

    def test_updates_off_hides_the_line_and_starts_no_check(self):
        privacy = types.ModuleType("gnoc_privacy")
        privacy.allowed = lambda flow: False
        with mock.patch.dict(sys.modules, {"gnoc_update": fake_updater(), "gnoc_privacy": privacy}), \
                mock.patch.object(GUI.threading, "Thread", side_effect=AssertionError("a check was started")):
            st = GUI.update_status()
        self.assertFalse(st["available"])
        self.assertIn("privacy", st.get("off", ""))

    def test_a_real_install_is_reported_as_installed(self):
        # a tarball/zip install: the new release lands in its own folder, _LAST_INSTALLED names it, the running
        # copy's VERSION stays the old one until restart
        with mock.patch.dict(sys.modules, {"gnoc_update": fake_updater(last="/releases/2026.12.2")}):
            self.assertEqual(GUI.update_install(), "started")
            self._wait()
        with GUI._UPD_LOCK:
            self.assertEqual(GUI._UPD["result"], "installed")
            self.assertEqual(GUI._UPD["error"], "")

    def test_a_downloaded_deb_that_was_not_installed_is_not_called_updated(self):
        upd = fake_updater(rc=0, output="Install it with:   sudo apt install /tmp/gnoc-chat.deb")
        with mock.patch.dict(sys.modules, {"gnoc_update": upd}):
            self.assertEqual(GUI.update_install(), "started")
            self._wait()
        with GUI._UPD_LOCK:
            self.assertEqual(GUI._UPD["result"], "")
            self.assertIn("Install it with", GUI._UPD["error"])

    def test_a_deb_install_that_changed_the_version_is_installed(self):
        upd = fake_updater(rc=0, after="2026.12.2")
        with mock.patch.dict(sys.modules, {"gnoc_update": upd}):
            self.assertEqual(GUI.update_install(), "started")
            self._wait()
        with GUI._UPD_LOCK:
            self.assertEqual(GUI._UPD["result"], "installed")


if __name__ == "__main__":
    unittest.main()
