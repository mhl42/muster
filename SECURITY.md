# Security policy

## Report a vulnerability

Report a vulnerability in private: open the **Security** tab of this repository and select **Report a vulnerability**. Do not open a public issue for it.

Include the commit you tested, your platform, the agent configuration involved (with secrets removed), and what happened.

## Supported versions

Only the latest commit on `main` gets security fixes.

## Scope

muster promises five things. A break in any of them is a vulnerability:

- A secret value from a credential file, a keychain or an environment variable appears in any output: terminal, HTML or JSON. For config files the promise covers every value muster recognises as a secret; LIMITS.md lists the two shapes it does not.
- muster makes a network request without `--check-updates`, or sends anything other than a public package name with it.
- muster runs a program other than `/usr/bin/security find-generic-password -s <service>` on macOS (which returns an item's attributes, not its password), or `<agent> --version` when you pass `--run-version`.
- muster writes anywhere other than the `--output` path you gave it.
- The local page can be read without the token, reached under another host name, made to run script, or made to load anything from outside.

These are not vulnerabilities, but we want to hear about them as bugs:

- An agent, credential or MCP server that muster misses or misreads.
- A finding that is wrong for your setup.
- A config layout that has changed in a supported agent.

## Known limits

See [LIMITS.md](LIMITS.md).
