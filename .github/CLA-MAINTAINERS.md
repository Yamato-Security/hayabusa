# CLA review and recordkeeping

CLA Assistant collects signatures for the [Yamato Security Contributor License Agreement, version 2.0](https://github.com/Yamato-Security/yamato-security.github.io/blob/468e7435ba6446d211feaacb2885efc12c8b69ae/CLA.md). It is linked to the whole Yamato-Security organization, and its signing page shows the text from the [organization CLA gist](https://gist.github.com/Shirofune-Security/3b88eda8200e0dafd2d04bb980d7ab88). A signature therefore counts in every organization repository, and nobody needs to register it in a file. CLA Assistant comments on each pull request and sets the `license/cla` status.

## Before merging a contribution

1. Check that `license/cla` has passed. If an author accepted through a separate written agreement instead, check the signed copy and note on the pull request that the acceptance is on file, without personal details.
2. For a signature made for a legal entity, find it in CLA Assistant's list of signatures. Check the rights holder, the signer's capacity and the covered accounts, and get any supporting authorization privately.
3. Look for authors that the status does not cover, such as `Co-authored-by` trailers, patches posted in issues and code copied from other contributors. Make sure their rights holders have accepted the agreement.
4. Review third-party material for its source, license and required notices, as CLA section 5 requires.
5. Keep written acceptances, authorizations and consents in private records.

## CLA Assistant settings

- Editing the gist creates a new CLA version, and CLA Assistant then asks contributors to sign again. Edit it only for a new version of the agreement, and update `CLA.md` and these documents with it.
- Bots that commit, such as Dependabot, can go on CLA Assistant's allowlist. Don't allowlist human contributors.
- `license/cla` blocks merging only if a repository administrator makes it a required status check for the protected branches.

## Earlier records

The [previous repository-specific checklist](https://github.com/Yamato-Security/hayabusa/blob/5a6507194b59c74b5f65f14e14bd44cad2436801/.github/CLA-MAINTAINERS.md), [previous terms](https://github.com/Yamato-Security/hayabusa/blob/5a6507194b59c74b5f65f14e14bd44cad2436801/CLA.md) and [historical local records](cla/signatures.json) remain available for checking earlier grants.
