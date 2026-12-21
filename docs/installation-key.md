# Installation key protection

The key at `~/.mirage/secret.key` is a 32-byte value encoded as hex. MIRAGE
uses it to mint marks and sign evidence, so keep it stable across restarts and
back it up securely. The key must never be copied into an incident, agent
prompt, Git repository, request log or public backup.

On first use, MIRAGE creates a private temporary file, writes and syncs the
complete key, and publishes it using an atomic, no-overwrite hard link. If
multiple instances start against the same directory, they read the winning
key rather than overwrite one another. The filesystem must support hard links;
MIRAGE does not fall back to an unsafe overwrite. Interrupted initialization
may leave a private temporary file in the directory.

On POSIX, the final key and directory entry must not be symlinks. The key must
be a regular file owned by the effective service user with no group or other
permission bits (normally 0600). A new directory is created with mode 0700;
an older directory such as 0755 is accepted if it is owned by the service user
and not writable by group or others. The operator must secure all ancestor
directories and any ACLs separately. On Windows, the key is still published
without overwriting, but the operator must provision appropriate private ACLs:
the POSIX checks do not establish Windows ACL security.

Missing keys are initialized; existing malformed or insecure keys cause startup
to fail rather than silently rotate. For an existing installation, inspect
ownership and permissions and restore the original key from a trusted backup
if it is damaged. Do not delete it just to make startup succeed: replacing
the key breaks recognition of earlier marks and can prevent verification of
earlier evidence. If it was exposed, follow an incident recovery and deliberate
rotation process.

This is local filesystem hardening, not encryption at rest or isolation from
arbitrary code running as the same user. It does not replace proper access
control, backups, process isolation, or an external secret manager.
