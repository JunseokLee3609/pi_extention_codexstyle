# Pi Codex Style

A terminal extension for Pi. It runs inside Pi and uses Pi's model registry and sign-in. It needs no viewer server.

## Install

Use a clean Pi profile. The extension manages the active tool list and overrides the seven file and shell tools. Do not install a second copy of SoL-Pi in this profile.

```sh
pi install git:github.com/JunseokLee3609/pi_extention_codexstyle
pi
```

Use `/login` in Pi and choose OpenAI Codex. The account needs access to `openai-codex/gpt-6-luna` for automatic review. Select the main model in Pi. The package does not install credentials or alter your model catalog.

For a separate profile, set `PI_CODING_AGENT_DIR` to a new private directory before both commands. In `pi config`, disable the built-in Codemode entry if Pi reports a duplicate. This package registers Pi's Codemode with nested model access disabled. Restart Pi after changing extension settings.

Tested on macOS with Pi 1.5.2, Node.js 26 and Python 3. The command sandbox requires macOS sandbox-exec or a compatible Linux isolation backend. Commands fail if isolation cannot be established.

## Permissions

Start Pi in the project directory. Use `/pi-permissions` to inspect the workspace and policy. Choose `/pi-permissions read-only` or `/pi-permissions workspace-write`. The default is workspace-write.

- Direct `read`, `write` and `edit` calls outside the workspace require an individual review. Protected locations such as Pi state and SSH keys stay blocked. Read-only mode blocks file changes.
- Bash and `exec_command` run under the OS sandbox. Expanded permission requests cover networking for one command. Writes remain restricted. Ordinary shell reads and `grep`, `find` and `ls` follow OS read permissions and protected-path exclusions. They can read other accessible files outside the workspace.
- Luna receives the proposed operation, recent task context and relevant evidence. It may allow, block or ask for confirmation. If review is unavailable, external file calls and public searches stop. Network commands may request explicit manual approval.
- Public searches require a fresh positive review on every call, with no confirmation dialog. Approved public queries or URLs go to Exa, arXiv or OpenAlex. An optional user-installed Ketch helper in the Pi profile takes precedence for web searches.
- Only tools registered by this extension are selected. Other installed extensions and commands entered directly by the terminal user run under Pi's own trust model.

## Tools and context

- `read`, `write`, `edit`, `bash`, `grep`, `find`, `ls`, `exec_command`, `write_stdin`, `codemode`
- `ketch_search`, `ketch_docs`, `ketch_scrape`, `arxiv_search`, `openalex_search`
- `request_user_input`, `get_goal`, `create_goal`, `update_goal`, `update_plan`, `obs_recall`

Use `/goal set <objective>`, `/goal pause`, `/goal resume` and `/goal clear`. Questions require an interactive terminal.

The package includes [SoL-Pi 0.1.1](https://github.com/NVlabs/SoL-Pi/tree/219568034fa54ed121ede80961655e33dfb9d0e3) modules for Observation Pack, Evidence-Preserving Reducer and Online Context Compact. The sandboxed write and edit tools implement Action Fusion with `then_run`. A failed follow-up leaves the edit in place. SoL-Pi keeps recoverable output in session storage. Long eligible diagnostic logs may be sent to Luna for reduction. Review, reduction and compaction can consume tokens.

Compatible OpenAI Codex sessions use V2 compaction with the selected model and fall back to Pi compaction when necessary. The extension suppresses speculative cache warming on this transport.

See [SoL-Pi license](vendor/sol-pi/LICENSE) and [third-party notices](vendor/sol-pi/THIRD_PARTY_NOTICES.md).

## Remove

```sh
pi remove git:github.com/JunseokLee3609/pi_extention_codexstyle
```

Re-enable built-in Codemode if you disabled it. The profile, session history and sign-in stay in place.

## Verify

On macOS, point `PIROOT` to the installed Pi package directory containing `dist/index.js` and run `node --test test.mjs`. The integration test uses isolated files, a real OS sandbox, scripted model decisions and local search fixtures.
