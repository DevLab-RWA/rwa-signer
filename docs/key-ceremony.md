# Auditor key ceremony

How to create the auditor key, keep it, sign with it and react when it is lost or exposed. For what to
check in the asset evidence itself, see the platform's
[auditor guide](https://github.com/DevLab-RWA/rwa-platform-evm/blob/v4.0.0/docs/auditor/auditor-guide.md).

## What you need

- A computer that will never connect to a network again (the offline machine), with an encrypted disk.
- Two new storage devices for key backups, and a separate one for moving packages and results.
- A password manager or a safe for the password, away from the keystore.
- A second person as a witness.
- A connected computer to download and check the signer.

## 1. Prepare the signer binary

On the connected computer, download the binary for the offline machine and `SHA256SUMS` from the release,
then check both:

```
gh attestation verify SHA256SUMS --repo DevLab-RWA/rwa-signer
shasum -a 256 -c SHA256SUMS --ignore-missing
```

The first command proves that this repository's release workflow produced the file. Write down the
binary's checksum on paper. You can also build the same binary yourself, see the
[README](../README.md#reproducible-build).

Copy the binary to the offline machine, compute its checksum there and compare it with the paper.
Repeat this for every update. Then make it executable:

```
chmod +x signer
```

## 2. Create the key

On the offline machine, with the witness present:

```
./signer keystore create --out auditor.json
```

The password is asked twice. It needs at least 12 bytes and six distinct characters, and must not be on
the weak-password list. A long random passphrase is better than the minimum. The command never
overwrites an existing file and never prints the private key.

Write the printed address and the date in the ceremony record, signed by you and the witness. Never write
the password or key there.

To move an existing key, use `signer keystore import --privkey-file <path> --out <path>`. The plaintext
key file must allow only its owner to read it (`chmod 600`). Deleting it does not reliably erase it from
an SSD, so prefer a new key.

## 3. Back up and test

1. Copy `auditor.json` to both backup devices. Keep them in different places.
2. Keep the password apart from every copy of the keystore.
3. Test a backup before the address is used on chain: on the offline machine, sign a test package with
   the restored copy and check the result with `signer verify`. Use a test deployment's policy.

There is no recovery phrase and no export command. Without the keystore file and its password, the key
is gone.

## 4. Write the policy file

The policy tells the signer which deployment you agreed to sign for. Get the values from the operator
through a channel you trust, check them against the chain on a connected computer, and type them on the
offline machine. Never take them from a `.rwa` package.

```json
{
  "chainId": "1",
  "controller": "<SupplyController address>",
  "vault": "<Vault address>",
  "auditor": "<the address from step 2, or the Safe address>",
  "projectId": "<project ID>",
  "profileDigest": "<digest of the active profile>",
  "maxAttestationLifetimeHours": 720
}
```

For a Safe auditor, each owner holds a separate key and repeats steps 1-3 on their own machine. Add the
owners and threshold to every owner's policy, and update all copies when the Safe changes:

```json
"safe": { "owners": ["<owner 1>", "<owner 2>", "<owner 3>"], "threshold": 2 }
```

Give the operator the address. The auditor is set on chain by the project admin, not by this tool.

## 5. Sign

1. Move the `.rwa` package to the offline machine on the transfer device. Do not keep the keystore,
   password or policy on that device.
2. Run `signer sign request.rwa --keystore auditor.json --policy policy.json`.
3. Compare the screen with your evidence: action, project, amount with decimals, Vault, record or
   operation ID, proofs, expiry. A warning about a missing proof means you must check that document
   elsewhere before signing.
4. Answer `y` only if everything matches. A signed mint or burn cannot be recalled by you.
   The signer does not replace an existing `signed-result.json`; move an old one away first.
5. Run `signer verify request.rwa signed-result.json --policy policy.json`.
6. Move only `signed-result.json` back. It holds no secrets, but anyone who has it can submit the
   authorization until it expires.

Safe owners each produce a share. `signer combine --policy policy.json <share.json>...` joins the shares,
then `verify` checks the final result.

Type the password at the prompt. `--password` leaks it to the process list and shell history, and
`--password-file` leaves it in plaintext on disk.

## 6. Keep the audit trail

The signer writes two files next to the keystore: `auditor.json.auditlog.jsonl` with unlocks and
signatures, and `auditor.json.auditlog.anchor.jsonl` with the hash of each entry. It refuses to sign when
they do not match.

Keep the anchor on a separate device with `--audit-anchor <path>`, away from the keystore and the main
log. An attacker who can change both files can rewrite the history. Compare the log with the mints and burns on chain at
regular intervals.

## If the key is lost

A lost key is one nobody can use: the keystore or its password is gone, with no sign of exposure.

1. Tell the project admin. No new mint or burn can be authorized until the auditor is replaced.
2. Hold a new ceremony from step 1 and give the admin the new address.
3. The admin schedules the change on chain. It takes effect after the project's
   `auditorChangeDelay`, 7 days by default.
4. Update the policy file with the new address.

For a Safe, the other owners replace the lost owner. This needs the Safe's current threshold of
working keys.

## If the key may be exposed

Treat a stolen device, a leaked password or an audit log entry you cannot explain as an exposure.

1. Tell the project admin at once and ask them to pause the project. The old key stays valid until the
   change takes effect, and pausing is what stops mint and burn in the meantime.
2. Keep the audit log and its anchor. Do not delete the keystore before the incident is reviewed.
3. Create a new key on a clean machine. Changing the old password does not help.
4. After the change takes effect, signatures naming the old auditor that were not submitted are
   rejected by the contract.

For a Safe, tell the other owners. One exposed owner key can authorize alone only when the threshold
is 1.
