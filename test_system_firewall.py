import os
import unittest
from unittest.mock import Mock,patch
os.environ['QT_QPA_PLATFORM']='offscreen'
from system_firewall import SystemFirewall, QMessageBox
from PySide6.QtWidgets import QApplication


class Firewall(unittest.TestCase):
    def test_isolation(self):
        app=QApplication.instance() or QApplication(['test'])
        demo=SystemFirewall(None,True)
        self.assertFalse(demo.opt.isEnabled())
        w=SystemFirewall(None)
        self.assertFalse(w.opt.isChecked())
        proc=w.proc=Mock()
        w.run("runtime")
        self.assertFalse(proc.mock_calls)
        w.opt.setChecked(True)
        w.run("incorrect")
        self.assertFalse(proc.mock_calls)
        w.run("permanent")
        proc.start.assert_called_once_with("/usr/bin/firewall-cmd",["--permanent","--list-all-zones"])
        w.error()
        with patch.object(QMessageBox,'question',return_value=QMessageBox.StandardButton.No):
            w.run("editor")
            proc.startDetached.assert_not_called()
        proc.startDetached.return_value=(True,1)
        with patch.object(QMessageBox,'question',return_value=QMessageBox.StandardButton.Yes):
            w.run("editor")
            proc.setProgram.assert_called_once_with("/usr/bin/firewall-config")
            proc.setArguments.assert_called_once_with([])
        demo.close()
        w.close()


if __name__=="__main__":
    unittest.main()
