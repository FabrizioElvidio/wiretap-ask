# Wiretap Ask

Wiretap Ask is an independent Linux desktop client for [Wiretap](https://github.com/aixisstudio/Wiretap). It shows which applications are waiting to connect, where they want to connect and how long you have to decide. You can allow or deny a request, save a decision and revoke it later.

The interface uses PySide6 and Qt Widgets. It follows your desktop's Qt style, colors, fonts and icon theme, including on KDE Plasma.

**Start with the offline preview.** It works without Wiretap, a token or administrator privileges. Live filtering requires a compatible Wiretap backend. Stock Wiretap v1.10.2 does not provide all the APIs this client uses.

## Try it on Fedora KDE

Run these commands as your desktop user. Only the package installation needs administrator privileges.

```bash
sudo dnf install git python3-pyside6
git clone https://github.com/FabrizioElvidio/wiretap-ask.git
cd wiretap-ask
./preview.sh
```

Select a Firefox request, choose **10 minutes**, check **All destinations** and click **Allow**. Open **Decisions** to revoke it. Select the unknown application to see how one-time decisions work. **Reset demo** restores all six sample requests.

The preview uses simulated traffic and leaves your firewall unchanged. Decisions disappear when you quit. The demo does not simulate reboot or process exit.

### Desktop integration

Run `./preview.sh --check` to inspect the Qt version, style, icon theme and tray availability. The launcher uses `/usr/bin/python3 -I`, so PySide6 must be available to the system interpreter.

To add the preview to your application menu, run `./menu.sh` from the directory where you plan to keep the repository. Run `./menu.sh remove` before moving or deleting it.

## Live operation

The backend intercepts traffic and enforces decisions. This repository contains the desktop client only. It does not install a privileged service or include the backend patches.

The client needs the extended Ask interface for pending requests, verdicts with request IDs, saved rules and settings. **Rules & activity** also uses the desk and socket interfaces. The status and verdict endpoints in stock v1.10.2 alone are insufficient. Follow [Wiretap issue #158](https://github.com/aixisstudio/Wiretap/issues/158) for the upstream discussion.

Choose one of the following connections to an already configured backend. Run the GUI as your desktop user. Keep credentials out of command arguments, screenshots and issue reports.

### Local Ask broker

The default client connects to `/run/wiretap-ask/ask.sock` and checks that its peer runs as root before sending the broker token. The broker must authorize your desktop user ID. Only the token reader below runs as root.

```bash
sudo cat /run/wiretap-ask/token | /usr/bin/python3 -I ask_qt.py
```

### Local Wiretap HTTP API

Use the API token from the same backend instance. The HTTP client connects to `127.0.0.1` on port `8000` by default. This example assumes the backend uses port `8001` and the indicated data directory. Adjust both to match your configuration.

```bash
/usr/bin/python3 -I ask_qt.py --http --port 8001 < "$HOME/.local/share/wiretap-hardened/api_token.txt"
```

If the client reports HTTP 404 when loading pending requests, check whether the backend provides `GET /security/ask/pending`. An HTTP 401 or 403 indicates an authentication or access problem.

### Managing connections

- Choose **Once**, a timed interval, process exit, the current Ask session, reboot or **Always**. Requests without a reliable application identity can be restricted to **Once**.
- Use **All destinations** only when the decision should cover the application's other destinations too.
- Open **Decisions** to review or revoke saved choices. Use **Rules & activity** to inspect rules and connection history.
- **Tools → System firewall** is optional and disabled by default. It can display firewalld zones and open the separate `firewall-config` editor. Changes made in that editor affect the system.

**Closing the client leaves backend filtering active.** To stop filtering, disable Ask and verify the backend status before quitting. Avoid running multiple enforcement services at once.

## Tests

From the repository root, run the offline suite with the same system Python used by the preview.

```bash
QT_QPA_PLATFORM=offscreen /usr/bin/python3 -m unittest discover -v
```

The tests cover the inbox, permission scope, simulated decisions, the policy editor and isolation of system firewall controls. They do not test kernel filtering, a live broker or the Plasma system tray.

## License

Wiretap Ask is licensed under the [GNU Affero General Public License, version 3](LICENSE) (`AGPL-3.0-only`).
