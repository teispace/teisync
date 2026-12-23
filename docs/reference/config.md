# Server configuration

Every key of `teisync.toml`, generated from [`deploy/teisync.example.toml`](../../deploy/teisync.example.toml), which
a test keeps complete: each key is there, set or commented out, with the comment that explains it. Secrets belong in
the environment, not the file: [Running in production § Environment
variables](../operations.md#environment-variables) lists every variable the server reads, and the
[configuration checklist](../operations.md#configuration-checklist) says which settings matter and why.

The server reads the file named on its command line (`teisync-server /etc/teisync/teisync.toml`), or `TEISYNC_CONFIG`,
or `teisync.toml` in the working directory.

<!-- teisync:config -->

## The whole file

```toml
{{#include ../../deploy/teisync.example.toml}}
```
