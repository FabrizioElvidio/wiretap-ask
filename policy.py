"""Advanced outbound rules and a local event viewer."""
from collections import Counter
from pathlib import Path
import json
from datetime import datetime
from PySide6.QtCore import QTimer, Qt, QSaveFile, QIODevice
from PySide6.QtWidgets import (QCheckBox, QComboBox, QDialog, QDialogButtonBox, QFileDialog,
    QFormLayout, QHBoxLayout, QScrollArea, QWidget, QAbstractItemView, QLabel, QLineEdit, QMessageBox, QPushButton, QSpinBox,
    QTreeWidget, QTreeWidgetItem, QVBoxLayout)
from desktop import columns

DESK = "/security/ask/desk"
SOCKETS = "/security/ask/sockets"
DEFAULT = dict(name="", description="", action="deny", enabled=False, log=True, priority=100,
               process="*", uid="*", protocol="*", source="*", sport="*", destination="*", dport="*",
               host="*",interface="*",parent="*",ancestor="*",pid="*",path_regex="",host_regex="")
LABELS = dict(host="Observed host or *.example.org",interface="Output interface",parent="Direct parent path",ancestor="Any ancestor path (32 levels)",
              pid="Process ID",path_regex="Path pattern (optional)",host_regex="Host pattern (optional)",process="Application identity or path", uid="User ID", source="Source IPs / CIDRs",
              destination="Destination IPs / CIDRs", sport="Source port", dport="Destination port",
              log="Log automatic decisions", priority="Priority (0 first)")


def from_event(event):
    return dict(DEFAULT, process=event["process"] or "*", destination=event["destination"],
                dport=str(event["dport"]), protocol=event["protocol"])


class Editor(QDialog):
    def __init__(self, parent, rule):
        super().__init__(parent)
        self.setWindowTitle("Advanced outbound rule")
        outer = QVBoxLayout(self)
        scroller=QScrollArea()
        scroller.setWidgetResizable(True)
        box=QWidget()
        scroller.setWidget(box)
        outer.addWidget(scroller)
        form = QFormLayout(box)
        self.resize(720, 700)
        self.inputs = {}
        for key, value in {**DEFAULT,**rule}.items():
            if key in ("action", "protocol"):
                field = QComboBox()
                field.addItems(["deny", "ask", "allow"] if key == "action" else ["*", "TCP", "UDP"])
                field.setCurrentText(value)
            elif type(value) is bool:
                field = QCheckBox()
                field.setChecked(value)
            elif key == "priority":
                field = QSpinBox()
                field.setRange(0, 999)
                field.setValue(value)
            else:
                field = QLineEdit(value)
            self.inputs[key] = field
            form.addRow(LABELS.get(key, key.title()), field)
        info = QLabel("Use * for any, commas for IP networks and 80-90 for port ranges. "
                      "Allow requires the full identity from an event. Rules persist until deleted. "
                      "First match wins. Host, PID and ancestry can only ask or deny. Use up to 32 comma-separated observed hosts or ? alone for missing names. Names may be shared. Enabling ancestry drops waiting requests for retry.")
        info.setWordWrap(True)
        form.addRow(info)
        buttons = QDialogButtonBox(QDialogButtonBox.StandardButton.Save | QDialogButtonBox.StandardButton.Cancel)
        buttons.accepted.connect(self.accept)
        buttons.rejected.connect(self.reject)
        outer.addWidget(buttons)

    def value(self):
        return {k: v.isChecked() if isinstance(v, QCheckBox) else v.value() if isinstance(v, QSpinBox)
                else v.currentText() if isinstance(v, QComboBox) else v.text().strip()
                for k, v in self.inputs.items()}


class Policy(QDialog):
    def __init__(self, parent):
        super().__init__(parent)
        self.setWindowTitle("Rules and activity")
        self.resize(980, 560)
        self.data = None
        self.filtered = []
        self.layout_box = QVBoxLayout(self)
        bar = QHBoxLayout()
        self.view = QComboBox()
        self.view.addItems(["Rules", "Events", "Applications", "Addresses", "Ports", "Users", "Actions", "Sockets", "Hosts", "Interfaces", "Archive"])
        self.view.currentIndexChanged.connect(self.select_view)
        self.find = QLineEdit()
        self.find.setPlaceholderText("Filter this snapshot…")
        self.find.textChanged.connect(self.render)
        bar.addWidget(self.view)
        bar.addWidget(self.find, 1)
        self.layout_box.addLayout(bar)
        controls=QHBoxLayout()
        self.layout_box.addLayout(controls)
        self.days=QComboBox()
        for n in (0,1,7,30):
            self.days.addItem(f"Keep {n} days" if n else "Disk history off", n)
        self.days.activated.connect(self.retention)
        controls.addWidget(self.days)
        self.search=QPushButton("Search archive")
        self.search.clicked.connect(lambda:self.page(0))
        self.older=QPushButton("Older")
        self.older.clicked.connect(lambda:self.page(self.data.get("before",0)))
        self.batch=QComboBox()
        self.batch.addItems(["Selected rules…","Enable","Disable","Delete"])
        self.batch.activated.connect(self.apply_batch)
        for control in (self.batch,self.search,self.older):
            controls.addWidget(control)
        controls.addStretch()
        self.tree = QTreeWidget()
        self.tree.setRootIsDecorated(False)
        self.tree.setAlternatingRowColors(True)
        self.tree.setSortingEnabled(True)
        self.tree.sortByColumn(-1, Qt.SortOrder.AscendingOrder)
        self.layout_box.addWidget(self.tree)
        self.buttons = QHBoxLayout()
        self.layout_box.addLayout(self.buttons)
        for label, fn in [("Refresh", self.load), ("New", self.new), ("Edit", self.edit),
                          ("Duplicate", self.duplicate), ("Toggle", self.toggle), ("Delete", self.delete),
                          ("From event", self.derive), ("Export", self.export), ("Clear events", self.clear), ("Import", self.import_rule)]:
            b = QPushButton(label)
            b.clicked.connect(lambda checked=False, callback=fn: callback())
            self.buttons.addWidget(b)
        self.info = QLabel()
        self.info.setTextFormat(Qt.TextFormat.PlainText)
        self.layout_box.addWidget(self.info)
        self.timer = QTimer(self)
        self.timer.timeout.connect(self.finish)
        self.load()

    def retention(self, index):
        if not self.data:
            return
        days=self.days.itemData(index)
        self.days.setCurrentIndex(self.days.findData(self.data.get("days",0)))
        if days==self.data.get("days",0):
            return
        msg=(f"Store new Ask decisions with network details on disk for up to {days} days "
             "(20,000 records)? A shorter retention removes older rows." if days else
             "Disable disk history and delete all archived events?")
        if QMessageBox.question(self,"Local history",msg,defaultButton=QMessageBox.StandardButton.No)==QMessageBox.StandardButton.Yes:
            self.view.setCurrentIndex(1)
            self.load(dict(days=days,revision=self.data["revision"]))

    def apply_batch(self,index):
        self.batch.setCurrentIndex(0)
        if not index or self.view.currentIndex()!=0 or not self.data:
            return
        selected=self.tree.selectedItems()
        if not 1<=len(selected)<=64:
            self.info.setText("Select 1–64 rules first.")
            return
        batch=[dict(index=i.data(0,Qt.ItemDataRole.UserRole),enabled=[None,True,False,None][index]) for i in selected]
        box=QMessageBox(self)
        box.setTextFormat(Qt.TextFormat.PlainText)
        box.setText(f"{self.batch.itemText(index)} {len(batch)} selected rules? Pending packets may be dropped. See details for scopes.")
        box.setDetailedText(json.dumps([self.data["rules"][x["index"]] for x in batch],indent=2))
        box.setStandardButtons(QMessageBox.StandardButton.Yes|QMessageBox.StandardButton.Cancel)
        box.setDefaultButton(QMessageBox.StandardButton.Cancel)
        if box.exec()==QMessageBox.StandardButton.Yes:
            self.load(dict(revision=self.data["revision"],batch=batch))

    def page(self, before):
        if self.data and self.data.get("days"):
            self.load(dict(before=before,query=self.find.text()))

    def select_view(self, mode):
        if mode==10:
            self.render()
            self.page(0)
        elif mode == 7:
            self.tree.clear()
            self.load()
        else:
            self.render()

    def load(self, change=None):
        if self.timer.isActive():
            return
        if self.view.currentIndex()==10 and change is None:
            self.page(0)
            return
        path = SOCKETS if self.view.currentIndex() == 7 and change is None else DESK
        self.setEnabled(False)
        self.future = self.parent().pool.submit(self.parent().api, path, change)
        self.timer.start(80)

    def finish(self):
        if not self.future.done():
            return
        self.timer.stop()
        self.setEnabled(True)
        try:
            result = self.future.result()
            if "archive" in result:
                self.data.update(result)
                self.data["query"]=self.find.text()
                self.render()
                return
            if "sockets" in result:
                self.data.update(result)
                self.render()
                return
            if "draft" in result:
                self.compose(-1,result["draft"])
                return
            if "revision" not in result:
                raise ValueError(result.get("note", "Update failed"))
            self.data = result
            self.filtered = []
            self.render()
        except Exception as exc:
            if self.view.currentIndex() == 7:
                self.filtered = []
                self.tree.clear()
                if self.data:
                    self.data.pop("sockets", None)
                for idx in range(self.buttons.count()):
                    self.buttons.itemAt(idx).widget().setVisible(idx == 0)
            self.info.setText(f"{exc} · Check fields or refresh stale rules. Review changes before retrying.")

    def render(self, *_):
        self.tree.clear()
        if not self.data:
            return
        mode = self.view.currentIndex()
        self.tree.setSelectionMode(QAbstractItemView.SelectionMode.ExtendedSelection if mode==0 else QAbstractItemView.SelectionMode.SingleSelection)
        self.days.setCurrentIndex(self.days.findData(self.data.get("days",0)))
        self.days.setEnabled(not self.data.get("demo",False))
        self.batch.setVisible(mode==0)
        self.search.setVisible(mode==10)
        self.search.setEnabled(bool(self.data.get("days")))
        self.older.setVisible(mode==10)
        self.older.setEnabled(bool(self.data.get("before")) and self.find.text()==self.data.get("query"))
        self.find.setPlaceholderText("Enter archive search, then press Search archive" if mode==10 else "Filter this snapshot…")
        headers = ["Name", "Priority", "Enabled", "Action", "Application", "Destination", "Port", "Protocol"]
        if mode == 7:
            headers = ["Executable", "UID", "PID", "Parent", "Source", "Destination", "State", "Started"]
        elif mode in (1,10):
            headers = ["Application", "Time", "PID", "Source", "Destination", "Action", "Reason", "Packets"]
        elif mode > 1:
            headers = [self.view.currentText(), "Records"]
        self.tree.setColumnCount(len(headers))
        self.tree.setHeaderLabels(headers)
        columns(self.tree)
        for col in ([4, 5] if not mode else [3, 4, 6] if mode in (1,10) else [4,5] if mode == 7 else []):
            self.tree.header().setSectionResizeMode(col, self.tree.header().ResizeMode.Interactive)
            self.tree.setColumnWidth(col, 150)
        q = self.find.text().casefold()
        records = self.data.get("sockets", []) if mode == 7 else self.data["events" if mode else "rules"]
        if mode==10:
            records=self.data.get("archive",[])
            q=""
        self.filtered = [(i,r) for i,r in enumerate(records) if q in " ".join(map(str,r.values())).casefold()]
        counts = Counter()
        for i, r in self.filtered:
            if mode in (8,9):
                counts[r.get("host" if mode==8 else "interface") or "Unknown"]+=1
                continue
            if 1 < mode < 7:
                app = r["process"] or "Unknown"
                counts[[app, r["destination"], str(r["dport"]), app.partition("@")[0], r["action"]][mode-2]] += 1
                continue
            if mode == 7:
                values = [r["process"], r["uid"], r["pid"], r["parent"], f'{r["source"]} · {r["sport"]}',
                          f'{r["destination"]} · {r["dport"]}' if r["destination"] else "—",
                          r["protocol"] + " · " + r["state"], datetime.fromtimestamp(r["started"]).isoformat(" ")]
            elif mode:
                values = [r["process"] or "Unknown", datetime.fromtimestamp(r["time"]).isoformat(" "),
                          r["pid"] or "—", f'{r["source"]} · {r["sport"]}',
                          f'{r["destination"]} · {r["dport"]} {r["protocol"]}',r["action"],r["reason"],r["packets"]]
                if r.get("host"):
                    values[4]+=" · observed "+r["host"]
                if r.get("interface"):
                    values[3]+=" · "+r["interface"]
            else:
                values = [r[k] for k in ("name","priority","enabled","action","process","destination","dport","protocol")]
                details = [k+"="+str(r[k]) for k in ("uid","pid","parent","ancestor","path_regex","source","sport","host","host_regex","interface")
                           if r.get(k) and r[k] != "*"]
                if details:
                    values[0] += " · " + " · ".join(details)
            item = QTreeWidgetItem(self.tree, list(map(str,values)))
            if mode == 0:
                item.setToolTip(0, str(values[0]).replace("&", "&amp;").replace("<", "&lt;"))
            item.setData(0, Qt.ItemDataRole.UserRole, i)
        for name, count in counts.most_common():
            QTreeWidgetItem(self.tree, [name,str(count)])
        for i in range(self.buttons.count()):
            self.buttons.itemAt(i).widget().setVisible(i in (0,7) or (1 <= i <= 5 and not mode)
                                                      or (i == 9 and not mode) or (i == 6 and mode in (1,10)) or (i == 8 and mode not in (0,7)))
        self.info.setText(f"{len(self.filtered)} records · Snapshot · Refresh for changes · Last 512 events in memory")

        if mode==10:
            self.info.setText(f"{len(self.filtered)} records on this page · Export saves this page" if self.data.get("days")
                              else "Enable disk history to archive future decisions.")
        if self.data.get("history_error") or self.data.get("history_lost"):
            self.info.setText(f"History incomplete · {self.data.get('history_error','')} · Lost {self.data.get('history_lost',0)}")
        if mode == 7:
            note = " · Truncated" if self.data.get("truncated") else ""
            self.info.setText(f"{len(self.filtered)} visible sockets · Refresh for changes" + note)

    def current(self):
        item = self.tree.currentItem()
        return item.data(0, Qt.ItemDataRole.UserRole) if item else None

    def change(self, index, rule):
        if not self.data:
            return
        text = "Delete " + self.data["rules"][index]["name"] if rule is None else json.dumps(rule, indent=2, ensure_ascii=False)
        box = QMessageBox(self)
        box.setTextFormat(Qt.TextFormat.PlainText)
        box.setText("Apply now? Matching denials also drop pending packets. Enabling ancestry drops all pending packets for retry.\n" + text)
        box.setStandardButtons(QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.Cancel)
        box.setDefaultButton(QMessageBox.StandardButton.Cancel)
        if box.exec() == QMessageBox.StandardButton.Yes:
            self.load(dict(index=index, rule=rule, revision=self.data["revision"]))

    def compose(self, i, row):
        editor = Editor(self, row)
        if editor.exec():
            self.change(i, editor.value())

    def new(self):
        self.compose(-1, DEFAULT)

    def edit(self):
        i = self.current()
        if i is not None:
            self.compose(i, self.data["rules"][i])

    def duplicate(self):
        i = self.current()
        if i is not None:
            self.compose(-1, dict(self.data["rules"][i], enabled=False, name=""))

    def derive(self):
        i = self.current()
        if i is not None:
            self.compose(-1, from_event(self.data["archive" if self.view.currentIndex()==10 else "events"][i]))

    def toggle(self):
        i = self.current()
        if i is not None:
            row = self.data["rules"][i]
            self.change(i, dict(row, enabled=not row["enabled"]))

    def delete(self):
        i = self.current()
        if i is not None:
            self.change(i, None)

    def clear(self):
        if QMessageBox.question(self, "Clear history", "Clear all Ask events, including hidden rows?",
                                defaultButton=QMessageBox.StandardButton.No) == QMessageBox.StandardButton.Yes:
            self.load(dict(clear_history=True, revision=self.data["revision"]))

    def import_rule(self):
        name, _ = QFileDialog.getOpenFileName(self, "Preview one rule · OpenSnitch allow becomes Ask",
                                             "", "JSON (*.json)")
        if not name:
            return
        try:
            path = Path(name)
            if not path.is_file() or path.stat().st_size > 8192:
                raise ValueError("Select one local rule up to 8 KiB")
            self.load(dict(preview=path.read_text(encoding="utf-8")))
        except (OSError,ValueError) as exc:
            self.info.setText(str(exc))

    def export(self):
        if not self.data:
            return
        name, _ = QFileDialog.getSaveFileName(self, "Export matching records (contains private network details)",
                                             "wiretap.json", "JSON (*.json)")
        if name:
            data = json.dumps([r for _,r in self.filtered], indent=2).encode()
            file = QSaveFile(name)
            if (not file.open(QIODevice.OpenModeFlag.WriteOnly) or file.write(data) != len(data)
                    or not file.commit()):
                self.info.setText("Export failed")
