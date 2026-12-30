# Wiretap Ask for Qt 6

Native Linux desktop companion for the patched 6a08bfa Ask backend. The network dashboard stays separate. Run the GUI as your desktop user.

## Preview

On Fedora KDE install `sudo dnf install python3-pyside6 plasma-integration plasma-breeze-qt6`.
Run `bash preview.sh --check` to see the loaded style and platform theme. Run `bash preview.sh` to open the preview.
This edition uses Fedora system Python and Qt. No virtual environment or forced theme. The old pip requirements file is omitted.
Optionally run `bash menu.sh` to register the offline preview for this user, or `bash menu.sh remove` to remove that launcher.
Run from a stable location if using the menu entry.

The preview uses the live widgets with synthetic data. Pick a Firefox row, choose a timed duration and All destinations, then Allow. Open Decisions to revoke it. Try the unknown process to see the once-only restriction. Reset demo restores the six requests. All simulated decisions disappear on exit. The preview has no firewall, token or server dependency. It does not simulate reboot or process lifecycle events.

## Live client

Use the Python interpreter with PySide6 installed. With the optional patched broker already running and your desktop UID configured, run the following from this directory. Use system Qt as in the preview.

```bash
sudo cat /run/wiretap-ask/token | /usr/bin/python3 -I ask_qt.py
```

Only the token reader runs as root. The broker uses its own credential. Do not paste it into chat. Closing the window leaves filtering unchanged. Turn Ask off and confirm its status before quitting if you want to stop filtering.

For a patched HTTP backend use `/usr/bin/python3 -I ask_qt.py --http --port 8001` with that backend's API token piped on stdin. The capture-only profile cannot enforce decisions. Avoid running two enforcement services together.

## Tests

Run with the same Python interpreter as the GUI.

```bash
QT_QPA_PLATFORM=offscreen /usr/bin/python3 test_qt.py
QT_QPA_PLATFORM=offscreen /usr/bin/python3 test_demo.py
```

These use fake requests and do not test the KDE tray or real kernel filtering.

## Advanced rules

Use Rules & activity to manage the additional policy and the journal and optional disk archive. Open Tools → System firewall in the live client to opt into firewalld integration. This is disabled in offline preview. See the accompanying REVIEW.md for enforcement limits and TRY-34.md for the two backend modes.

Run all six local tests with `/usr/bin/python3 -m unittest discover` in this directory.
