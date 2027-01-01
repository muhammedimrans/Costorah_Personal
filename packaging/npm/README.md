# costorah

Installs [Costorah](https://costorah.com), a local guard for the AI agents on your laptop (Claude
Code, Cursor, MCP servers), and starts its guided setup.

```sh
npx costorah
```

Costorah is free on one laptop, approvals on your phone included; only more laptops will cost something. The checks on your laptop are
always free and need no account ([plans](https://costorah.com/plans)).

That downloads the prebuilt `aineb-agent` for your Mac, Linux or Windows computer from the project's GitHub release
(nothing is compiled), checks the release signature and the file's SHA-256, puts it in `~/.local/bin`
(`%LOCALAPPDATA%\Programs\Costorah` on Windows), and runs
`aineb-agent setup`, which explains each step and asks before it changes anything.

- `npx costorah setup --yes` takes every default without asking.
- `npx costorah --install-only` installs without starting setup.
- `npx costorah doctor` (or any other `aineb-agent` command) runs that command, installing first if needed.

The package has no install scripts: nothing runs until you run `costorah`. The agent lives in `~/.local/bin`
or `%LOCALAPPDATA%\Programs\Costorah` (`COSTORAH_BIN_DIR` to change), not inside npm's folders, so your agents' hooks keep working after npm cleans its
cache. To remove it: `aineb-agent uninstall claude-code`, `aineb-agent uninstall cursor`, `aineb-agent mcp unwrap`,
stop the service (`systemctl --user disable --now costorah-agent` on Linux,
`launchctl bootout gui/$(id -u)/com.costorah.agent` on macOS, `schtasks /Delete /TN Costorah\Agent /F` on Windows),
then delete `~/.local/bin/aineb-agent` (on Windows, the `Costorah` folder in `%LOCALAPPDATA%\Programs`).

## Licence

Source-available under the [PolyForm Strict License 1.0.0](https://github.com/muhammedimrans/Costorah_Personal/blob/main/LICENSE):
personal, non-commercial use only; no copying, changing or redistributing the code.
