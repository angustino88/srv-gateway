# Publishing releases

The gateway reads what the existing build tools upload. For a package `LabMango` in one Artifactory repository:

```text
tool-metadata/LabMango/index.json
tool-metadata/LabMango/3.0.0/meta.json
tool-packages/LabMango/LabMango-3.0.0.zip
```

Both folder names can be changed per application.

`index.json`:

```json
{
  "latest": "3.0.0",
  "versions": [
    {
      "version": "3.0.0",
      "metadata_url": "3.0.0/meta.json",
      "metadata_sha256": "<SHA-256 of the uploaded meta.json, hex>"
    }
  ],
  "signature": "<base64>"
}
```

The signature is Ed25519 over the index without `signature`, as JSON with sorted keys and no spaces
(`json.dumps(index, sort_keys=True, separators=(",", ":"))`).

`meta.json` needs `version` and `checksum` (`{"algorithm": "sha256", "value": "<hex>"}`; `sha512` also works).
`download_url`, `size_bytes`, `released_at`, `changelog` and `requires` (`{"os": [...], "arch": [...]}`) are optional.
Download addresses must stay below the configured Artifactory address.

## Add `metadata_sha256`

The signature covers only `index.json`. Without `metadata_sha256`, somebody with write access to the repository can
replace `meta.json` and the package together, and the signature stays valid. With it, the signature also covers the
checksum of every package.

The field is optional, so old indexes keep working. `gatewayctl app check` shows for each version whether its checksum
is covered. In the build tools it takes one more value per entry: the hash of the exact `meta.json` bytes uploaded. Do
not edit `meta.json` after signing: the gateway refuses a release that does not match, and answers update checks for it
with an error.

## Release steps

1. Upload the package, then `meta.json`, then the signed `index.json`. This order never shows a release that is not
   complete.
2. Run `gatewayctl app check <app>`, or press **Read again** in the console.
3. For a careful rollout, set the rollout share of `stable` to a few percent *before* step 1, then raise it.

If a release is bad, press **Recall** in the console. Devices that already run it go back to the newest allowed release
at their next check. Do not reuse a version number: publish the fix under a new one.

## Changing the signing key

List the new public key next to the old one, sign with the new key, then remove the old one.
