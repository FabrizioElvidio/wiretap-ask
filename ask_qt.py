"""Standalone Linux user-session client for Wiretap's live Ask queue."""
import argparse
from pathlib import Path
import http.client
import json
import os
import re
import sys
import time
from concurrent.futures import ThreadPoolExecutor

if __name__ == "__main__":
    sys.path.insert(0, str(Path(__file__).resolve().parent))
from desktop import application, columns
from policy import DESK, SOCKETS, Policy
from system_firewall import SystemFirewall
from PySide6.QtCore import Qt, QTimer
from PySide6.QtGui import QIcon
from PySide6.QtWidgets import (QApplication, QCheckBox, QComboBox, QHBoxLayout, QLabel,
                               QMainWindow, QMenu, QMessageBox, QPushButton, QStyle,
                               QSystemTrayIcon, QTreeWidget, QTreeWidgetItem, QVBoxLayout, QWidget, QSpinBox, QDialog)


DURATIONS = {"Once": "once", "10 minutes": "10m", "Custom": "custom", "Until process exit": "exit",
             "Ask session": "session", "Until reboot": "boot", "Always": "permanent"}
LIVE = "/security/ask/pending"
VOTE = "/security/ask/verdict"
RULES = "/security/ask/rules"


class Client:
    def __init__(self, token, port):
        self.token, self.port = token, port

    def __call__(self, path, body=None):
        delete = path == "revoke"
        if path not in (LIVE, VOTE, DESK, SOCKETS, "/settings", RULES, "revoke"):
            raise ValueError("Unexpected endpoint")
        if delete:
            if not re.fullmatch("[0-9a-f]{32}", body):
                raise ValueError("Invalid rule ID")
            path, body = RULES + "/" + body, None
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=3)
        try:
            conn.request("DELETE" if delete else "GET" if body is None else "POST", path,
                         None if body is None else json.dumps(body),
                         {"X-Wiretap-Token": self.token, "Content-Type": "application/json"})
            res = conn.getresponse()
            if res.status != 200:
                raise RuntimeError(f"HTTP {res.status}")
            return json.loads(res.read())
        finally:
            conn.close()


def make_vote(row, life, wide, allow):
    once = row.get("once_only") or not row["process"] or life == "once"
    vote = {k: row[k] for k in ("process", "request_id", "remote_ip", "remote_port", "proto")}
    return dict(vote, once=once, lifetime="session" if once else life,
                all_destinations=wide and not once, allow=allow)


def endpoint(row):
    ip = row["remote_ip"]
    if ":" in ip:
        ip = "[" + ip + "]"
    return f"{ip}:{row['remote_port']}  ·  {row['proto']}"


class Decisions(QDialog):
    def __init__(self, parent):
        super().__init__(parent)
        self.setWindowTitle("Saved decisions")
        self.resize(800, 360)
        layout = QVBoxLayout(self)
        self.tree = QTreeWidget()
        self.tree.setHeaderLabels(["Application", "Destination", "Action", "Duration"])
        columns(self.tree)
        layout.addWidget(self.tree)
        self.info = QLabel()
        self.info.setTextFormat(Qt.TextFormat.PlainText)
        layout.addWidget(self.info)
        row = QHBoxLayout()
        self.refresh = QPushButton("Refresh")
        self.refresh.setIcon(QIcon.fromTheme("view-refresh"))
        self.refresh.clicked.connect(lambda: self.load())
        row.addWidget(self.refresh)
        self.remove = QPushButton("Revoke selected")
        self.remove.setIcon(QIcon.fromTheme("edit-delete"))
        self.remove.clicked.connect(self.revoke)
        row.addWidget(self.remove)
        layout.addLayout(row)
        self.timer = QTimer(self)
        self.timer.timeout.connect(self.done_reading)
        self.load()

    def load(self, token=None):
        self.refresh.setEnabled(False)
        self.remove.setEnabled(False)
        self.info.setText("Updating…")
        api = self.parent().api

        def update():
            if token and not api("revoke", token).get("ok"):
                raise RuntimeError("Decision changed. Refresh and retry.")
            return api(RULES)["rules"]

        self.future = self.parent().pool.submit(update)
        self.timer.start(100)

    def done_reading(self):
        if not self.future.done():
            return
        self.timer.stop()
        self.tree.clear()
        self.refresh.setEnabled(True)
        try:
            rows = self.future.result()
            for row in rows:
                dst = "All destinations" if row["remote_ip"] == "*" else endpoint(row)
                life = row["lifetime"] if row["seconds_left"] is None else str(row["seconds_left"]) + " s"
                if row["pid"]:
                    life += " · PID " + str(row["pid"])
                item = QTreeWidgetItem(self.tree, [row["process"], dst, "Allow" if row["allow"] else "Deny", life])
                item.setToolTip(0, row["process"].replace("<", "‹"))
                item.setData(0, Qt.ItemDataRole.UserRole, row["id"])
            self.info.setText(f"{len(rows)} decisions at last refresh. Revocation affects future requests.")
            self.remove.setEnabled(bool(rows))
        except Exception as exc:
            self.info.setText(str(exc))

    def revoke(self):
        item = self.tree.currentItem()
        if not item:
            return
        token = item.data(0, Qt.ItemDataRole.UserRole)
        dialog = QMessageBox(self)
        dialog.setTextFormat(Qt.TextFormat.PlainText)
        dialog.setText("Revoke this decision?\n" + " · ".join(item.text(i) for i in range(4)))
        dialog.setStandardButtons(QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.Cancel)
        dialog.setDefaultButton(QMessageBox.StandardButton.Cancel)
        if dialog.exec() == QMessageBox.StandardButton.Yes:
            self.load(token)


class Inbox(QMainWindow):
    def __init__(self, api, preview=False):
        super().__init__()
        self.api = api
        self.system = SystemFirewall(self,preview)
        self.menuBar().addMenu("&Tools").addAction("System firewall…", self.system.show)
        self.setWindowTitle("Wiretap  ·  Outbound connections")
        self.resize(790, 500)
        self.setMinimumSize(640, 380)
        self.setWindowIcon(QIcon.fromTheme("security-high", self.style().standardIcon(
            QStyle.StandardPixmap.SP_MessageBoxInformation)))
        self.pool = ThreadPoolExecutor(max_workers=1)
        self.rows, self.groups, self.items = {}, {}, {}
        self.current = self.future = None
        self.running = self.failed = self.sending = False
        self.next_read = 0
        box = QWidget()
        self.setCentralWidget(box)
        layout = QVBoxLayout(box)
        top = QHBoxLayout()
        self.title = QLabel("Connecting…")
        font = self.title.font()
        if font.pointSizeF() > 0:
            font.setPointSizeF(font.pointSizeF() * 1.2)
        font.setBold(True)
        self.title.setFont(font)
        top.addWidget(self.title, 1)
        self.switch = QPushButton("Enable Ask")
        self.switch.setEnabled(False)
        self.switch.clicked.connect(self.toggle)
        self.rules = QPushButton("Decisions")
        self.rules.setIcon(QIcon.fromTheme("view-list-details"))
        self.rules.clicked.connect(self.show_rules)
        self.advanced = QPushButton("Rules && activity")
        self.advanced.setIcon(QIcon.fromTheme("view-history"))
        self.advanced.clicked.connect(self.show_policy)
        top.addWidget(self.advanced)
        top.addWidget(self.rules)
        top.addWidget(self.switch)
        layout.addLayout(top)
        self.tree = QTreeWidget()
        self.tree.setHeaderLabels(["Application / destination", "Local port", "Packets", "Time left"])
        self.tree.setUniformRowHeights(True)
        columns(self.tree)
        self.tree.setAlternatingRowColors(True)
        self.tree.currentItemChanged.connect(self.selection)
        layout.addWidget(self.tree, 1)
        self.detail = QLabel("Select a pending connection.")
        self.detail.setTextFormat(Qt.TextFormat.PlainText)
        self.detail.setWordWrap(True)
        self.detail.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        layout.addWidget(self.detail)
        options = QHBoxLayout()
        self.duration = QComboBox()
        duration_label = QLabel("&Duration:")
        duration_label.setBuddy(self.duration)
        options.addWidget(duration_label)
        self.duration.addItems(list(DURATIONS))
        self.duration.currentIndexChanged.connect(self.controls)
        options.addWidget(self.duration)
        self.minutes = QSpinBox()
        self.minutes.setRange(1, 1440)
        self.minutes.setValue(30)
        self.minutes.setSuffix(" min")
        options.addWidget(self.minutes)
        self.wide = QCheckBox("All destinations")
        options.addWidget(self.wide)
        options.addStretch()
        self.buttons = []
        for label, allow in (("Deny", False), ("Allow", True)):
            button = QPushButton(label)
            button.setIcon(QIcon.fromTheme("dialog-ok" if allow else "dialog-cancel"))
            button.clicked.connect(lambda _, a=allow: self.vote(a))
            self.buttons.append(button)
            options.addWidget(button)
        layout.addLayout(options)
        self.tray = None
        self.last_notice = -100.0
        if QSystemTrayIcon.isSystemTrayAvailable():
            self.tray = QSystemTrayIcon(self.windowIcon(), self)
            menu = QMenu(self)
            menu.addAction("Show pending connections", self.reveal)
            menu.addAction("Quit companion", self.close)
            self.tray.setContextMenu(menu)
            self.tray.activated.connect(lambda reason: self.reveal()
                                        if reason == QSystemTrayIcon.ActivationReason.Trigger else None)
            self.tray.messageClicked.connect(self.reveal)
            self.tray.show()
        self.timer = QTimer(self)
        self.timer.timeout.connect(self.step)
        self.timer.start(80)
        self.controls()
        self.step()

    def show_policy(self):
        dialog = Policy(self)
        dialog.setAttribute(Qt.WidgetAttribute.WA_DeleteOnClose)
        dialog.show()

    def show_rules(self):
        dialog = Decisions(self)
        dialog.setAttribute(Qt.WidgetAttribute.WA_DeleteOnClose)
        dialog.show()

    def reveal(self):
        if self.isMinimized() or not self.isVisible():
            self.showNormal()
        self.raise_()
        self.activateWindow()

    def controls(self):
        row = self.rows.get(self.current)
        active = bool(row and self.running and not self.sending and not self.failed)
        self.duration.setEnabled(bool(active and not row.get("once_only") and row["process"]))
        self.minutes.setVisible(self.duration.currentText() == "Custom")
        self.minutes.setEnabled(self.duration.isEnabled())
        self.wide.setEnabled(self.duration.isEnabled() and self.duration.currentIndex() > 0)
        if not self.wide.isEnabled():
            self.wide.setChecked(False)
        for b in self.buttons:
            b.setEnabled(active)
        self.switch.setEnabled(not self.sending and (self.failed or self.future is None))
        icon = "view-refresh" if self.failed else "media-playback-stop" if self.running else "media-playback-start"
        if self.switch.property("currentIcon") != icon:
            self.switch.setProperty("currentIcon", icon)
            self.switch.setIcon(QIcon.fromTheme(icon))
        self.switch.setText("Retry" if self.failed else "Disable Ask" if self.running else "Enable Ask")

    def selection(self, item, previous):
        self.current = item.data(0, Qt.ItemDataRole.UserRole) if item else None
        self.duration.setCurrentIndex(0)
        self.wide.setChecked(False)
        row = self.rows.get(self.current)
        extra = " · ".join(filter(None, [row.get("interface"), "IP context: "+row["network_hint"] if row.get("network_hint") else "", "observed "+row["host"] if row.get("host") else "",
                                          "PID "+str(row["pid"]) if row.get("pid") else "",
                                          "parent "+row["parent"] if row.get("parent") else ""])) if row else ""
        self.detail.setText(f"{row['process'] or 'Unknown'}  →  {endpoint(row)}  {extra}"
                            if row else "Select a pending connection.")
        self.controls()

    def render(self, data):
        was_empty = not self.rows
        self.running = data["running"]
        self.rows = {r["request_id"]: r for r in data["pending"]}
        self.tree.setUpdatesEnabled(False)
        self.tree.blockSignals(True)
        try:
            for token in self.items.keys() - self.rows.keys():
                item = self.items.pop(token)
                item.parent().removeChild(item)
            for token, row in self.rows.items():
                name = row["process"] or "Unknown · once only"
                if name not in self.groups:
                    group = QTreeWidgetItem(self.tree)
                    group.setExpanded(True)
                    self.groups[name] = group
                if token not in self.items:
                    item = QTreeWidgetItem(self.groups[name], [endpoint(row), str(row["src_port"])])
                    item.setData(0, Qt.ItemDataRole.UserRole, token)
                    self.items[token] = item
                self.items[token].setText(2, str(row["packets"]))
                self.items[token].setText(3, f"{(row['remaining_ms'] + 999)//1000} s")
            for name, group in list(self.groups.items()):
                if group.childCount():
                    group.setText(0, f"{name}   ({group.childCount()})")
                else:
                    self.tree.takeTopLevelItem(self.tree.indexOfTopLevelItem(group))
                    del self.groups[name]
            if self.current not in self.items:
                self.tree.setCurrentItem(None)
                self.selection(None, None)
        finally:
            self.tree.blockSignals(False)
            self.tree.setUpdatesEnabled(True)
        self.title.setText(f"{len(self.rows)} pending  ·  {len(self.groups)} applications"
                           if self.running else "Ask is disabled")
        if data.get("error"):
            self.title.setText("Check firewall state")
            self.statusBar().showMessage(data["error"])
        if self.tray:
            self.tray.setToolTip("Wiretap · " + self.title.text())
        if self.rows and was_empty:
            if not self.isActiveWindow():
                QApplication.alert(self)
                if self.tray and self.tray.supportsMessages() and time.monotonic() - self.last_notice >= 10:
                    self.last_notice = time.monotonic()
                    self.tray.showMessage(QApplication.applicationDisplayName(),
                                          "Outbound connections are awaiting your decision.")

        self.controls()

    def vote(self, allow):
        row = self.rows.get(self.current)
        if not row or self.sending or self.failed:
            return
        life = DURATIONS[self.duration.currentText()]
        if life == "custom":
            life = f"ttl_{self.minutes.value()}"
        body = make_vote(row, life, self.wide.isChecked(), allow)
        if not body["once"]:
            scope = "ALL destinations" if body["all_destinations"] else endpoint(row)
            question = QMessageBox(self)
            question.setTextFormat(Qt.TextFormat.PlainText)
            question.setText(f"{'Allow' if allow else 'Deny'} · {self.minutes.text() if life.startswith('ttl_') else self.duration.currentText()}\n"
                             f"{row['process']}\n{scope}\n\nMatching pending requests are included. "
                             "Shared network helpers can serve several applications.")
            question.setStandardButtons(QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.Cancel)
            question.setDefaultButton(QMessageBox.StandardButton.Cancel)
            if question.exec() != QMessageBox.StandardButton.Yes or self.current != row["request_id"]:
                return
        self.send(VOTE, body)

    def toggle(self):
        if self.failed:
            self.failed = False
            self.next_read = 0
            self.switch.setEnabled(False)
            self.statusBar().clearMessage()
            return
        if not self.running and QMessageBox.question(self, "Wiretap",
                "Enable filtering? Unanswered requests follow the saved timeout policy.",
                defaultButton=QMessageBox.StandardButton.No) != QMessageBox.StandardButton.Yes:
            return
        self.send("/settings", {"settings": {"ask_enabled": not self.running}})

    def send(self, path, body):
        self.sending = True
        self.future = self.pool.submit(self.api, path, body)
        self.controls()

    def step(self):
        if self.failed:
            return
        if self.future is None:
            if time.monotonic() >= self.next_read:
                self.future = self.pool.submit(self.api, LIVE)
            return
        if not self.future.done():
            return
        future, self.future = self.future, None
        try:
            result = future.result()
            if self.sending:
                self.sending = False
                self.next_read = 0
                self.statusBar().showMessage(result.get("ask", {}).get("error") or
                    result.get("note") or ("Saved" if result.get("ok") else "No longer pending"), 6000)
                self.tree.setCurrentItem(None)
                self.selection(None, None)
            else:
                self.render(result)
                self.next_read = time.monotonic() + (0.32 if self.running else 1.5)
        except Exception as exc:
            self.failed = True
            self.sending = False
            self.render({"running": False, "pending": []})
            self.title.setText("Firewall status unknown")
            self.statusBar().showMessage(f"Connection failed · {exc}")
            self.controls()

    def closeEvent(self, event):
        if (self.running or self.failed) and QMessageBox.question(
                self, "Wiretap", "Closing will leave filtering unchanged. Quit the companion?",
                defaultButton=QMessageBox.StandardButton.No) != QMessageBox.StandardButton.Yes:
            event.ignore()
            return
        self.timer.stop()
        self.pool.shutdown(wait=False, cancel_futures=True)
        event.accept()


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--http", action="store_true", help="Use the full Wiretap HTTP backend")
    parser.add_argument("--port", type=int, default=8000)
    args = parser.parse_args()
    if os.geteuid() == 0:
        sys.exit("Run the GUI as your desktop user.")
    if sys.stdin.isatty():
        sys.exit("Pipe the API token via stdin.")
    token = sys.stdin.readline(257).strip()
    if not re.fullmatch(r"[a-zA-Z0-9._-]{32,256}", token) or not 1 <= args.port <= 65535:
        sys.exit("Invalid token or port.")
    app = application()
    if args.http:
        client = Client(token, args.port)
    else:
        sys.path.insert(0, str(Path(__file__).resolve().parent))
        from broker_client import Broker
        client = Broker(token)
    window = Inbox(client)
    window.show()
    sys.exit(app.exec())
