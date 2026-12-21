# Pi Codex Style

A terminal extension for Pi. It runs inside Pi and uses Pi's model registry and sign-in. It needs no viewer server.

## Install

### 1. Install Pi

Choose **one** row. If `pi --version` already works, skip to step 2. For npm, pnpm, Yarn Classic and Bun, check that `node --version` reports Node.js 22.19 or later. These commands pin Pi 1.5.2, the version tested with this extension. Homebrew and Nix track their current releases.

| Package manager | Run in your terminal |
| --- | --- |
| [npm](https://github.com/earendil-works/pi/blob/main/packages/coding-agent/docs/quickstart.md) | `npm install -g --ignore-scripts @earendil-works/pi-coding-agent@1.5.2` |
| [pnpm](https://pnpm.io/cli/add) | `pnpm add -g @earendil-works/pi-coding-agent@1.5.2` |
| [Yarn Classic (1.x)](https://classic.yarnpkg.com/lang/en/docs/cli/global/) | `yarn global add @earendil-works/pi-coding-agent@1.5.2 --ignore-scripts` |
| [Bun](https://bun.com/docs/pm/cli/add) | `bun add -g @earendil-works/pi-coding-agent@1.5.2` |
| [Homebrew](https://formulae.brew.sh/formula/pi-coding-agent) | `brew install pi-coding-agent` |
| [Nix](https://github.com/earendil-works/pi/blob/main/packages/coding-agent/docs/quickstart.md) | `nix profile add github:earendil-works/pi/stable` |

If you do not have Node.js yet, the [official Pi installer](https://github.com/earendil-works/pi/blob/main/packages/coding-agent/docs/quickstart.md) can set it up on macOS or Linux.

```sh
curl -fsSL https://pi.dev/install.sh | sh
```

### 2. Check the prerequisites

Run these commands in the terminal where you will use Pi. Pi uses Git to clone this extension and npm by default to install Git package dependencies. The extension requires Python 3.9+ and an OS sandbox on macOS or Linux.

```sh
pi --version
git --version
npm --version
python3 --version
```

### 3. Install the extension

For a separate profile, set `PI_CODING_AGENT_DIR` to a new private directory before both commands. Repeat this export in each new terminal before you run any `pi` command for that profile.

```sh
export PI_CODING_AGENT_DIR="$HOME/.pi/codex-style"
```

In the same terminal, change to your project folder. The following [Pi package commands](https://github.com/earendil-works/pi/blob/main/packages/coding-agent/docs/packages.md) are the same for every installation method.

Use a clean Pi profile. The extension manages the active tool list and overrides the seven file and shell tools. Do not install a second copy of SoL-Pi in this profile.

```sh
pi install git:github.com/JunseokLee3609/pi_extention_codexstyle
pi
```

### 4. Check the extension and sign in

In the terminal, `pi list` should include `git:github.com/JunseokLee3609/pi_extention_codexstyle`. Inside Pi, run `/pi-permissions` to check the workspace path, permission mode and reviewer without sending a model request.

#### Default reviewer

Use `/login` in Pi and choose OpenAI Codex. The account needs access to `openai-codex/gpt-6-luna` for automatic review. Select the main model in Pi. The package does not install credentials or alter your model catalog.

#### Startup messages

- **No models available** — sign in with `/login` and check `/model`. If your account lacks the default reviewer, select an available review model in `/pi-permissions`.
- **fd installed** — Pi downloaded the file finder used by terminal autocomplete. Pi reuses the local copy on subsequent starts.
- **builtin:codemode** — version 0.4.0 registers the sandboxed tool as `pi_codemode` and leaves the built-in out of the active tool list. You can keep Pi's default configuration.

To update this extension in the current profile, run the following in your shell, then use `/reload` inside Pi or start a new Pi process.

```sh
pi update git:github.com/JunseokLee3609/pi_extention_codexstyle
```

<details>
<summary>Legacy workaround for version 0.3.0 only</summary>

In `pi config`, disable the built-in Codemode entry if Pi reports a duplicate. This package registers Pi's Codemode with nested model access disabled. Restart Pi after changing extension settings.

</details>

Tested on macOS with Pi 1.5.2, Node.js 26 and Python 3. The command sandbox requires macOS sandbox-exec or a compatible Linux isolation backend. Commands fail if isolation cannot be established.

## Permissions

Start Pi in the project directory. Use `/pi-permissions` to inspect the workspace and policy. Choose `/pi-permissions read-only` or `/pi-permissions workspace-write`. The default is workspace-write.

Open `/pi-permissions` when Pi is idle to select the sandbox, approval policy, reviewer and review effort. Use `/pi-permissions show` to inspect without editing. Preferences persist in the current Pi profile's `pi-codex-permissions.json`. Each new session reads its own workspace from the current directory.

| Command inside Pi | Behaviour |
| --- | --- |
| `/pi-permissions approval auto-review` | **Approve for me** (default). The selected AI reviews requests to expand access. Public search requires a positive AI decision every time. |
| `/pi-permissions approval on-request` | Ask the user before an external file operation or a network expansion. |
| `/pi-permissions approval untrusted` | Also ask for workspace edits, non-trusted commands and interactive input. |
| `/pi-permissions approval never` | Deny access expansions without a prompt. |
| `/pi-permissions reviewer openai-codex/gpt-6-luna medium` | Select an authenticated reviewer and supported reasoning effort. |
| `/pi-permissions effort low` | Change only the reviewer's reasoning effort. |

Public search is available only in **Approve for me**. The reviewer can receive proposed actions and task context. Choose a provider you trust. Changing it leaves the main model and SoL-Pi log reducer unchanged.

### Default policy details

- Direct `read`, `write` and `edit` calls outside the workspace require an individual review. Protected locations such as Pi state and SSH keys stay blocked. Read-only mode blocks file changes.
- Bash and `exec_command` run under the OS sandbox. Expanded permission requests cover networking for one command. Writes remain restricted. Ordinary shell reads and `grep`, `find` and `ls` follow OS read permissions and protected-path exclusions. They can read other accessible files outside the workspace.
- Luna receives the proposed operation, recent task context and relevant evidence. It may allow, block or ask for confirmation. If review is unavailable, external file calls and public searches stop. Network commands may request explicit manual approval.
- Public searches require a fresh positive review on every call, with no confirmation dialog. Approved public queries or URLs go to Exa, arXiv or OpenAlex. An optional user-installed Ketch helper in the Pi profile takes precedence for web searches.
- Only tools registered by this extension are selected. Other installed extensions and commands entered directly by the terminal user run under Pi's own trust model.

## Tools and context

- `read`, `write`, `edit`, `bash`, `grep`, `find`, `ls`, `exec_command`, `write_stdin`, `pi_codemode`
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
