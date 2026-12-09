# proxykepler

HTTP(S) debugging proxy with a native UI, in the spirit of Proxyman / Charles.
Rust + egui, same look as dbkepler.

```sh
./start.sh                  # installs missing deps (asks first), builds (release), runs
./start.sh --debug          # faster compile
./start.sh --headless 9090  # proxy only, traffic logged to stdout
./install.sh                # … or install as an app (/Applications on macOS, menu entry on Linux)
./update.sh                 # later: pull the newest code and reinstall (the app shows "⬆ Update" when a release is out)
./install.sh --uninstall    # remove the app (keeps settings + root CA)
```

## Features

- **Capture** HTTP, HTTPS (MITM with a local root CA) and WebSocket traffic; plain CONNECT
  tunnels for hosts that aren't decrypted.
- **Inspector**: overview, headers, query / form, cookies, raw; bodies decoded
  (gzip / deflate / br), JSON pretty-printed with highlighting, hex view, image preview.
- **Filter** by text, status class, content type and domain (sidebar).
- **Repeat**, **Edit & repeat**, **Compose** new requests; **Copy as cURL**; **Export HAR**.
- **Rules**: Block, Map Local (answer from a file), Map Remote (send to another server).
- **SSL proxying** on/off, include list, bypass list (Apple services bypassed by default —
  they pin certificates).
- **System proxy** toggle (macOS `networksetup`, GNOME `gsettings`); restored on exit,
  Ctrl-C, terminal close, and at the next start after a crash.
- **Certificate** window: one-click trust (macOS login keychain / Linux system store),
  shell setup for CLI tools, phone setup via `http://proxy.kepler/`.

## HTTPS

On first start proxykepler creates its root CA in the config directory
(macOS `~/Library/Application Support/proxykepler`, Linux `~/.config/proxykepler`;
override with `PROXYKEPLER_HOME`). Trust it via **🔒 Certificate › Install & trust**.
Apps that pin certificates will fail the handshake: the failed tunnel shows up in red;
add the host to the bypass list (right-click › Bypass SSL for domain).

Quick test:

```sh
curl -x http://127.0.0.1:9090 https://example.com
```

## Data on disk

Captured traffic lives in memory only. On disk (the config directory above): `settings.json`,
the root CA + key, `proxykepler-bundle.pem`, and `maplocal/` response copies.
**⚙ Settings › Data & privacy** clears traffic, deletes Map Local files, or deletes all data
(including the CA in the keychain / system store) and quits.

## Shortcuts

| Key | Action |
| --- | --- |
| ↑ / ↓ | select previous / next request |
| ⌘F | filter |
| ⌘K | clear |
| ⌘R | repeat selected |
| ⌘⇧C | copy selected as cURL |
| ⌫ | delete selected |

## Releases

```sh
scripts/release.sh patch|minor|major   # bump version, commit, tag vX.Y.Z, push
```

Installed apps check the tags of the repo they were built from (`git ls-remote`, at start
and every 6 h, never prompting for credentials) and offer the update in the status bar.
`PROXYKEPLER_NO_UPDATE_CHECK=1` turns the check off.

## Development

```sh
cargo test
PROXYKEPLER_SHOT=/tmp/shot.png cargo test screenshot -- --ignored   # offscreen UI render
```

## License

MIT — see [LICENSE](LICENSE).
Fonts: Inter and JetBrains Mono (SIL Open Font License 1.1, see `assets/fonts/`).
