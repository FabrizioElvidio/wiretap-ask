"""Offline demo of the real PySide6 widgets. All decisions stay in memory."""
import os
import sys
import time

if __name__ == "__main__":
    sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from demo_policy import Desk, preview_rule
from policy import DESK, SOCKETS
from desktop import application, report
from ask_qt import QApplication, Inbox, LIVE, RULES, VOTE, QLabel, QPushButton


class Demo:
    def __init__(self):
        self.counter = 0
        self.saved = []
        self.reset()

    def reset(self):
        self.desk = Desk()
        self.desk.has_names=True
        self.rows = []
        for app, ip, port, proto in [
            ("1000@1.2.3:/usr/bin/firefox", "192.0.2.12", 443, "TCP"),
            ("1000@1.2.3:/usr/bin/firefox", "2001:db8::40", 443, "UDP"),
            ("1000@1.2.3:/usr/bin/firefox", "198.51.100.9", 80, "TCP"),
            ("1000@1.2.4:/usr/bin/kmail", "203.0.113.8", 993, "TCP"),
            ("1000:/usr/bin/pasta.avx2", "192.0.2.12", 443, "TCP"),
            (None, "2001:db8::1", 53, "UDP"),
        ]:
            self.counter += 1
            self.rows.append(dict(process=app, request_id=str(self.counter), remote_ip=ip,
                                  remote_port=port, proto=proto, src_port=41000+len(self.rows),
                                  packets=1, network_hint="Sample network", host="example.org",interface="demo0", once_only=not app or app.endswith('pasta.avx2')))
        self.end = time.monotonic() + 180

    def __call__(self, path, body=None):
        now = time.monotonic()
        if now >= self.end:
            self.rows.clear()
        self.saved = [r for r in self.saved if r['until'] is None or r['until'] > now]
        if path == SOCKETS:
            return dict(truncated=False,sockets=[dict(process="/usr/bin/firefox", uid=1000,pid=200,
                        parent=100, started=int(time.time())-600, source="192.0.2.1",sport=40200,
                        destination="192.0.2.12",dport=443,protocol="TCP",state="ESTABLISHED")])
        if path == DESK:
            if body is not None and set(body) == {"preview"}:
                return {"draft": preview_rule(body["preview"])}
            if body is not None:
                self.desk.update(body)
            return dict(self.desk.snapshot(),demo=True)
        if path == 'reset':
            self.saved.clear()
            self.reset()
            return dict(ok=True, note='Simulation reset')
        if path == LIVE:
            return dict(running=True, pending=[dict(r, remaining_ms=int((self.end-now)*1000))
                                                for r in self.rows])
        if path == RULES:
            return dict(rules=[dict(r,seconds_left=None if r['until'] is None else
                                    int(r['until']-now)) for r in self.saved])
        if path == 'revoke':
            before=len(self.saved)
            self.saved=[r for r in self.saved if r['id'] != body]
            return dict(ok=len(self.saved)<before)
        if path != VOTE:
            raise ValueError('Offline demo only')
        match=next((r for r in self.rows if all(r[k]==body[k] for k in
            ('process','request_id','remote_ip','remote_port','proto'))),None)
        if not match or (match['once_only'] and not body['once']):
            return dict(ok=False)
        self.desk.record((match["process"] or "",match["remote_ip"],match["remote_port"],match["proto"]),
                         ("192.0.2.1" if ":" not in match["remote_ip"] else "2001:db8::8", match["src_port"]),
                         None, 1, body["allow"], "demo",context=dict(host="example.org",interface="demo0"))
        wide=not body['once'] and body['all_destinations']
        self.rows=[r for r in self.rows if r != match and not (wide and r['process']==match['process'])]
        if not body['once']:
            life=body['lifetime']
            minutes=10 if life=='10m' else int(life[4:]) if life.startswith('ttl_') else None
            self.saved.append(dict(match,id=match['request_id'],allow=body['allow'],lifetime=life,
                                   remote_ip='*' if wide else match['remote_ip'],pid=None,
                                   until=now+minutes*60 if minutes else None))
        return dict(ok=True,note='Simulated decision only')


class Preview(Inbox):
    def __init__(self):
        super().__init__(Demo(),preview=True)
        self.setWindowTitle("Wiretap Ask · Offline demo")
        self.switch.hide()
        bar=self.centralWidget().layout()
        bar.insertWidget(0,QLabel("OFFLINE DEMO    •    Sample connections only. Your firewall is unchanged."))
        self.reload=QPushButton("Reset demo")
        self.reload.clicked.connect(self.reset_demo)
        bar.itemAt(1).layout().addWidget(self.reload)
        self.resize(840,550)

    def reset_demo(self):
        if not self.sending:
            self.send('reset',None)

    def closeEvent(self,event):
        self.running=self.failed=False
        super().closeEvent(event)


if __name__=='__main__':
    if os.geteuid()==0:
        sys.exit("Run the preview as your desktop user.")
    app=application(preview=True)
    report(app)
    if '--check' in sys.argv:
        sys.exit(0)
    window=Preview()
    window.show()
    sys.exit(app.exec())
