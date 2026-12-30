"""Offline window integration test. No network or root privileges required."""
import os
import time
import unittest

os.environ["QT_QPA_PLATFORM"] = "offscreen"
from ask_qt import Decisions, RULES, QApplication, Inbox, LIVE, VOTE, make_vote


class Smoke(unittest.TestCase):
    def test_inbox(self):
        app = QApplication.instance() or QApplication(["ask-test"])
        rows = [dict(request_id=str(n), process="948:/usr/bin/i2pd" if n < 145 else
                     "1000:/usr/bin/pasta.avx2" if n < 197 else "1000:/app/lib/firedragon/firedragon",
                     remote_ip="192.0.2.2", remote_port=443, proto="TCP", src_port=3000+n,
                     packets=1, remaining_ms=18000) for n in range(208)]
        votes = []
        saved = [dict(id="r", process="1000:/opt/test", remote_ip="*", allow=True,
                      lifetime="permanent", seconds_left=None, pid=None)]

        def api(path, body=None):
            if path == RULES:
                return {"rules": list(saved)}
            if path == "revoke" and body == "r":
                saved.clear()
                return {"ok": True}
            if path == LIVE:
                return {"running": True, "pending": list(rows)}
            assert path == VOTE
            votes.append(body)
            rows.pop(197)
            return {"ok": True}

        def wait(predicate):
            until = time.monotonic() + 5
            while not predicate() and time.monotonic() < until:
                app.processEvents()
                time.sleep(.005)
            self.assertTrue(predicate())

        w = Inbox(api)
        w.show()
        wait(lambda: len(w.items) == 208)
        self.assertEqual(len(w.groups), 3)
        decisions = Decisions(w)
        wait(lambda: decisions.tree.topLevelItemCount() == 1)
        decisions.load("r")
        wait(lambda: decisions.refresh.isEnabled() and not decisions.tree.topLevelItemCount())
        self.assertFalse(saved)
        decisions.close()
        w.tree.topLevelItem(0).setExpanded(False)
        w.tree.topLevelItem(1).setExpanded(False)
        w.tree.setCurrentItem(w.items["197"])
        self.assertTrue(w.buttons[0].isEnabled())
        if os.getenv("ASK_PREVIEW"):
            w.grab().save(os.environ["ASK_PREVIEW"])
        w.buttons[0].click()
        wait(lambda: len(w.items) == 207)
        self.assertEqual(votes[0]["request_id"], "197")
        self.assertTrue(votes[0]["once"])
        self.assertFalse(votes[0]["allow"])
        self.assertFalse(w.buttons[0].isEnabled())
        w.tree.setCurrentItem(w.items["0"])
        w.duration.setCurrentIndex(1)
        w.wide.setChecked(True)
        w.tree.setCurrentItem(w.items["1"])
        self.assertFalse(w.wide.isChecked())
        self.assertEqual(w.duration.currentIndex(), 0)
        rows.clear()
        wait(lambda: not w.items)
        self.assertFalse(w.current)
        w.running = False
        w.close()

    def test_unknown(self):
        vote = make_vote(dict(process=None, request_id="q", proto="UDP", remote_ip="::1",
                              remote_port=53), "permanent", True, False)
        self.assertTrue(vote["once"])
        self.assertFalse(vote["all_destinations"])


if __name__ == "__main__":
    unittest.main()
