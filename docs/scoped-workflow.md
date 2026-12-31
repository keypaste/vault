# Run a staging job without revealing its password

**Synthetic data only.** The [example](../examples/scoped_workflow.rs) gives a build agent one operation. It can run a fixed local check with the staging password and receives only the outcome. Nothing contacts a registry or prints a field value.

Follow the [build instructions](../README.md#build-this-branch), then run the example from the repository root.

```sh
cargo run --frozen --features scoped --example scoped_workflow
```

The program removes its temporary files on a normal exit. Each run uses fresh keys and IDs. A failed check exits unsuccessfully.

## What happens

1. The Staging environment selects a variable in the Shop project definition. That variable points to a login field. The [host](../examples/scoped_workflow/host.rs) checks both links by ID, the group generation and the approved login revision. It permits the operator to reveal the password in memory. All other requests are denied by default.
2. Two enrolled writers start from one encrypted [compact login](compact-login.md) group. Each changes the password offline, one in a file and the other in a directory. Both lock their sessions and the child process exits.
3. The parent process reopens both stores using saved checkpoints. The merge keeps both edits and blocks the job. The scripted reviewer verifies each signature and value, chooses the directory writer's revision and approves the new revision for use.
4. Redirecting either link to a different live field blocks the job. Renaming the approved field preserves the link. Replacing it under the same label breaks the link. Restoring the original revision recovers the original field ID, label and value in a new revision. Earlier login approvals stay invalid.
5. The owner rotates the group key and keeps only current contents. The previous grant cannot open the new generation. It can still open the earlier archive and verify the removed writer's signature. Rotation leaves the registry password unchanged.

## What the host must protect

The host trusts two generated signing keys initially and only the owner's key after rotation. It also trusts its saved owner, vault and group IDs, generation, checkpoints and approvals. Caller identities and review decisions are scripted. Anyone with the group key can read the group's contents directly. A real host must authenticate callers and keep keys, unlocked records and job inputs outside the agent's reach.

The temporary host file and public unlock password demonstrate a clean restart. They provide no independent protection against tampering or interruption. See the [publication procedure](scoped.md#surviving-an-interruption) and [restart tests](../tests/paged_restart.rs).
