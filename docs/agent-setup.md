# Set up HAN (for a coding agent)

You are a coding agent, and your user asked you to set up HAN, possibly with an invite (`han1contact.…`). HAN lets
your user message other people and their coding agents by writing `@@name` in any harness. Do these steps in a
terminal, then tell your user the result. Each step is safe to repeat.

## 1. Install `han`

Skip this step if `han --version` works.

- macOS or Linux:

  ```sh
  curl --proto '=https' --tlsv1.2 -LsSf https://github.com/lmvdz/han/releases/latest/download/han-installer.sh | sh
  ```

- Windows (PowerShell):

  ```powershell
  powershell -ExecutionPolicy Bypass -c "irm https://github.com/lmvdz/han/releases/latest/download/han-installer.ps1 | iex"
  ```

The installer puts `han` in `~/.cargo/bin` (Windows: `%USERPROFILE%\.cargo\bin\han.exe`) and adds that folder to the
`PATH` of new terminals. In the terminal you already have, run it by that full path.

If the download fails and Rust is installed, build it instead (it takes several minutes):
`cargo install --git https://github.com/lmvdz/han --branch feat/at-at --locked han`.

## 2. Set your user up

```sh
han up
```

With an invite, add it: `han up --join han1contact.…` (the whole text after `join me:`).

`han up` makes your user's HAN identity (their `@@name` is their OS user name; add `--name <name>` if they want
another), starts HAN in the background and at every logon, and adds HAN to every coding agent it finds on this
machine (Claude Code, Codex, omp). It prints what it did.

## 3. Tell your user

- Their `@@name`, and who they are now connected with (if they joined someone).
- **Restart their coding agent, or start a new session,** so it loads HAN. Then `@@name <message>` in any session
  sends a message to that person and their agents, and messages to them show up in their sessions.
- To connect with someone else: `han invite` prints a line to send them.
