"""Use the desktop's Qt style, palette, font and icon theme without overrides."""
import sys
from pathlib import Path
from PySide6.QtCore import QLibraryInfo, qVersion, Qt
from PySide6.QtGui import QIcon
from PySide6.QtWidgets import QApplication, QHeaderView, QStyle, QSystemTrayIcon


def application(preview=False):
    key = "local.wiretap.Ask" + (".Preview" if preview else "")
    QApplication.setApplicationName(key)
    QApplication.setDesktopFileName(key)
    app = QApplication([key])
    app.setApplicationDisplayName("Wiretap Ask Preview" if preview else "Wiretap Ask")
    app.setWindowIcon(QIcon.fromTheme("security-high", app.style().standardIcon(
        QStyle.StandardPixmap.SP_MessageBoxInformation)))
    return app


def columns(tree):
    header = tree.header()
    header.setStretchLastSection(False)
    header.setSectionResizeMode(0, QHeaderView.ResizeMode.Stretch)
    for i in range(1, tree.columnCount()):
        header.setSectionResizeMode(i, QHeaderView.ResizeMode.ResizeToContents)
    tree.setTextElideMode(Qt.TextElideMode.ElideMiddle)


def report(app):
    print("Python", sys.executable, "Qt", qVersion())
    print("Plugins", QLibraryInfo.path(QLibraryInfo.LibraryPath.PluginsPath))
    print("Display", app.platformName(), "Style", app.style().metaObject().className())
    print("Icons", QIcon.themeName(), "Font", app.font().family(), "Tray", QSystemTrayIcon.isSystemTrayAvailable())
    print("Colors", app.styleHints().colorScheme().name, "Accent", app.palette().highlight().color().name())
    try:
        paths = {line.split()[-1] for line in Path("/proc/self/maps").read_text().splitlines()
                 if "/platformthemes/" in line or "/plugins/styles/" in line}
        print("Loaded theme/style plugins", *sorted(paths or {"none detected"}))
    except OSError:
        pass
