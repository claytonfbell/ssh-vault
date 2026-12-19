---
description: Show the command to install ssh-vault as a root-owned binary
---

Show the user this exact command to run themselves from the repository root. Do not execute it, call a shell tool, build the binary, or install anything. Do not use shell interpolation. Output only this command in a `bash` code block:

```bash
cargo build --release && sudo install -m 755 -o root -g wheel target/release/ssh-vault /usr/local/bin/ssh-vault
```
