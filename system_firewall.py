"""Desktop user only. Never invoke the Ask broker or change firewall rules here."""
import os
from PySide6.QtCore import QProcess, QProcessEnvironment, QTimer
from PySide6.QtWidgets import (QCheckBox, QDialog, QHBoxLayout, QLabel, QMessageBox,
                               QPlainTextEdit, QPushButton, QVBoxLayout)


class SystemFirewall(QDialog):
    def __init__(self,parent,preview=False):
        super().__init__(parent)
        self.setWindowTitle("System firewall · firewalld")
        self.resize(690,460)
        layout=QVBoxLayout(self)
        self.opt=QCheckBox("Enable firewalld integration for this session")
        layout.addWidget(self.opt)
        info=QLabel("Offline demo · System tools disabled." if preview else
                    "Read zones here. Make system-wide changes in the separate firewalld editor.")
        info.setWordWrap(True)
        layout.addWidget(info)
        self.opt.setEnabled(not preview and os.geteuid()!=0)
        bar=QHBoxLayout()
        self.buttons=[]
        for key,label in (("runtime","Runtime zones"),("permanent","Permanent zones"),("editor","Open firewall-config")):
            button=QPushButton(label)
            button.clicked.connect(lambda checked=False,k=key:self.run(k))
            self.buttons.append(button)
            bar.addWidget(button)
        layout.addLayout(bar)
        self.out=QPlainTextEdit()
        self.out.setReadOnly(True)
        layout.addWidget(self.out)
        self.proc=QProcess(self)
        self.proc.setWorkingDirectory("/")
        env=QProcessEnvironment.systemEnvironment()
        env.insert("PATH","/usr/bin:/bin")
        self.proc.setProcessEnvironment(env)
        self.timer=QTimer(self)
        self.timer.setSingleShot(True)
        self.timer.timeout.connect(self.proc.kill)
        self.proc.finished.connect(self.finished)
        self.proc.errorOccurred.connect(self.error)
        self.proc.readyReadStandardOutput.connect(self.read)
        self.opt.toggled.connect(self.controls)
        self.controls()

    def controls(self):
        if not self.opt.isChecked():
            self.out.clear()
        for b in self.buttons:
            b.setEnabled(self.opt.isChecked() and self.opt.isEnabled())

    def read(self):
        self.raw.extend(self.proc.readAllStandardOutput().data())
        if len(self.raw)>524288:
            self.proc.kill()

    def error(self,*_):
        self.timer.stop()
        self.out.setPlainText("Cannot read zones. Check firewall-cmd and firewalld.")
        self.opt.setEnabled(True)
        self.controls()

    def finished(self,code,status):
        self.timer.stop()
        self.read()
        if code or status != QProcess.ExitStatus.NormalExit or len(self.raw)>524288:
            self.error()
            return
        self.out.setPlainText(self.raw.decode(errors="replace"))
        self.opt.setEnabled(True)
        self.controls()

    def run(self,key):
        if not self.opt.isEnabled() or not self.opt.isChecked() or os.geteuid()==0:
            return
        if key=="editor":
            if QMessageBox.question(self,"System firewall","Open firewall-config? Changes there affect the system.",
                                    defaultButton=QMessageBox.StandardButton.No)!=QMessageBox.StandardButton.Yes:
                return
            self.proc.setProgram("/usr/bin/firewall-config")
            self.proc.setArguments([])
            if not self.proc.startDetached()[0]:
                self.out.setPlainText("Install firewall-config to use the editor.")
            return
        if key not in ("runtime","permanent"):
            return
        self.raw=bytearray()
        self.opt.setEnabled(False)
        self.controls()
        self.out.clear()
        self.timer.start(10000)
        args=["--list-all-zones"]
        if key=="permanent":
            args.insert(0,"--permanent")
        self.proc.start("/usr/bin/firewall-cmd",args)
