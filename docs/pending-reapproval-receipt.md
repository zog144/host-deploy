# Complete an already-produced pending same-custody reapproval

The ordinary complete command remains unchanged. For a pending reapproval
whose exact producer command previously succeeded under the independently
maintained writer fence, the administrator may select its independently
retained successful receipt:

    python -I -B -m zog.host_deploy.compiler_adoption_authority complete \
        --expected-existing-reapproval-receipt-sha256 RECEIPT_SHA256

The digest is SHA-256 of the complete JSON receipt serialized with sorted keys,
compact separators and ASCII escapes, **not** the approval ID or the digest of
an indented stdout file. Compute it from the authentic already-retained
successful producer output; do not construct a receipt from the approval.
Keep the existing protected decision, current installation selection and
current boot, external Project/runtime/grant writer exclusion, exact receipt
chain and all original evidence. Confirm that the producer completed and no
competing writer or grant is present. The command refuses an initial adoption,
missing, changed, superseded, stale or mismatched receipt and never falls back
to producer execution. Exact retry after an interrupted promotion is supported.

Under the authority lock, verify the selected installation and pending
selector (including independent approval bytes), check no old grants, read
the exact current receipt chain tip as the selected Project user, and use the
same installed producer's read-only custody reobservation. The child receives
the independently selected configuration digest and receipt identity. This
read-only inspection does not call the protected admission CLI or publish a
receipt; root checks the exact receipt against the protected decision. Verify
installation and selection again, recheck no old grants and current receipt,
then use existing durable promotion. No change to six-field verifier output,
protected opening admission, root ownership, ACL policy or directory mode.

## Existing measured aggregate

Changing an installed, measured Host-deploy file changes the installation
being approved. To recover an already-pending decision on the existing PR96
aggregate, **do not replace any installed module** or repin the aggregate.
After independent exact source acceptance, the standalone
`src/zog/host_deploy/compiler_adoption_authority.py` at the accepted successor
may be independently selected and staged as an exact root-owned
non-writable administrator script outside the measured installation.
Verify its full SHA-256 against the independent acceptance, stage under a
protected canonical root-owned directory, and run with the existing
decision-selected installed Python in isolated mode:

    "$SELECTED_PYTHON" -I -B "$REVIEWED_ADMIN_SOURCE" complete \
        --expected-existing-reapproval-receipt-sha256 "$RECEIPT_SHA256"

No source overlay, PYTHONPATH, package installation, permission change or
manual selector edit is needed. The script calls the actual installed
verifier and the exact existing installed Image-build readback as before.
Inspect the authority journal and protected selector after success: both
must be current and journal receipt must equal the selected digest. Do not
invalidate or create another approval merely to consume this exact receipt.

This operation does not authorize compilation or grant publication. PR60
Image-build's protected selector reader opens each ancestor for directory
read permission: a search-only protected directory can separately prevent
the subsequent plan/build producer admission. Do not widen its permissions
or put an ACL back in order to circumvent this. Coordinate that concrete
access boundary with Image-build before attempting a new opening.
