import os
import time
import unittest
os.environ['QT_QPA_PLATFORM']='offscreen'
from demo import Demo,Preview
from ask_qt import QApplication, LIVE, VOTE, RULES, make_vote


class TestDemo(unittest.TestCase):
    def test_scope(self):
        demo=Demo()
        row=demo(LIVE)['pending'][0]
        self.assertTrue(demo(VOTE,make_vote(row,'10m',True,True))['ok'])
        self.assertEqual(len(demo(LIVE)['pending']),3)
        rule=demo(RULES)['rules'][0]
        self.assertEqual(rule['remote_ip'],'*')
        self.assertTrue(demo('revoke',rule['id'])['ok'])
        self.assertFalse(demo(RULES)['rules'])
        self.assertFalse(demo(VOTE,make_vote(row,'once',False,True))['ok'])

    def test_window(self):
        app=QApplication.instance() or QApplication(['preview'])
        w=Preview()
        w.show()
        def wait(count):
            limit=time.monotonic()+4
            while len(w.items)!=count and time.monotonic()<limit:
                app.processEvents()
                time.sleep(.01)
            self.assertEqual(len(w.items),count)
        wait(6)
        self.assertTrue(w.switch.isHidden())
        w.tree.setCurrentItem(w.items['1'])
        if os.getenv('ASK_PREVIEW'):
            w.grab().save(os.environ['ASK_PREVIEW'])
        w.buttons[0].click()
        wait(5)
        w.reload.click()
        wait(6)
        w.close()

if __name__=='__main__':
    unittest.main()
