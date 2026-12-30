import os
import time
import unittest
os.environ["QT_QPA_PLATFORM"]="offscreen"
from demo import Preview, QApplication
from policy import Editor, Policy, DEFAULT, from_event, DESK


class TestPolicy(unittest.TestCase):
    def test_roundtrip(self):
        app = QApplication.instance() or QApplication(["desk"])
        w = Preview()
        w.show()

        def wait(predicate):
            limit=time.monotonic()+5
            while not predicate() and time.monotonic()<limit:
                app.processEvents()
                time.sleep(.01)
            self.assertTrue(predicate())

        wait(lambda:len(w.items)==6)
        w.tree.setCurrentItem(w.items["1"])
        w.buttons[0].click()
        wait(lambda:len(w.items)==5)
        dialog = Policy(w)
        dialog.show()
        wait(lambda:dialog.data)
        event = dialog.data["events"][0]
        self.assertEqual(event["action"],"deny")
        e = Editor(dialog,from_event(event))
        e.inputs["name"].setText("example")
        row = e.value()
        self.assertFalse(row["enabled"])
        dialog.load(dict(index=-1,rule=row,revision=dialog.data["revision"]))
        wait(lambda:dialog.isEnabled())
        self.assertEqual(dialog.data["rules"],[row])
        for i in range(7):
            dialog.view.setCurrentIndex(i)
            self.assertEqual(dialog.tree.topLevelItemCount(),1)
        dialog.view.setCurrentIndex(7)
        wait(lambda:dialog.isEnabled())
        self.assertEqual(dialog.tree.topLevelItem(0).text(0),"/usr/bin/firefox")
        dialog.find.setText("absent")
        self.assertEqual(dialog.tree.topLevelItemCount(),0)
        dialog.find.clear()
        dialog.view.setCurrentIndex(1)
        app.processEvents()
        if os.getenv("DESK_SCREEN"):
            dialog.grab().save(os.environ["DESK_SCREEN"])
        dialog.load(dict(index=0,rule=None,revision=dialog.data["revision"]))
        wait(lambda:dialog.isEnabled())
        self.assertEqual(dialog.data["rules"],[])
        dialog.close()
        w.close()


if __name__=="__main__":
    unittest.main()
