# Signing policy

Catalog definitions live only in `../catalog/lists.json`. Do not create a second
approved-inventory file here. `public-keys.json` maps approved key IDs to raw 32-byte
Ed25519 public keys in base64. The first key, `lava-catalog-2026-12`, was created on
2026-12-28. Its private half exists only as a secret of the `catalog-signing` environment,
where nobody can read it back. If it is lost or leaked, create a new key under a new ID.
`retired-keys.json` is optional and can verify prior checkpoints only.

Keep the private key in the protected `catalog-signing` environment. Protect main and
require trusted review of inventory, signing code and workflow changes. Public PR code
must never access signing secrets. The environment permits protected main only; production
publisher credentials have no write access here. Automatic renewals run reviewed main code
and do not require human approval of provider content updates.
