# Publishing this repo to GitHub

The repo is already initialised, committed, and (if the GitHub CLI was
available) pushed. This file documents how it was done and how to do it by hand.

## What was already run locally

```bash
git init
git config user.name  "Marco Spagnuolo"
git config user.email "mspagnuolo22@outlook.it"
git add -A
git commit -m "Proxy / IP fingerprinting home lab"
git branch -M main
```

## Option A — GitHub CLI (one command)

If [`gh`](https://cli.github.com/) is installed and authenticated
(`gh auth login`):

```bash
gh repo create marco-spagn/proxy-detection-lab \
    --public --source=. --remote=origin --push
```

This creates the remote repo and pushes `main` in one step.

## Option B — create the empty repo in the web UI, then push

1. Go to <https://github.com/new> and create a repository named
   **`proxy-detection-lab`** under the `marco-spagn` account.
   - Visibility: **Public**
   - **Do NOT** add a README, .gitignore, or license (this repo already has them;
     adding them creates a conflicting initial commit).
2. Wire up the remote and push:

```bash
git remote add origin https://github.com/marco-spagn/proxy-detection-lab.git
git push -u origin main
```

If you use SSH instead of HTTPS:

```bash
git remote add origin git@github.com:marco-spagn/proxy-detection-lab.git
git push -u origin main
```

## Verify

```bash
git remote -v
git log --oneline -1
```

Final URL: <https://github.com/marco-spagn/proxy-detection-lab>
