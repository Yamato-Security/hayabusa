# CLA signature registry and merge check

The existing `cla/required` status checks the PR opener, commit authors and human co-authors. It reads the [organization registry](https://github.com/Yamato-Security/yamato-security.github.io/blob/main/cla-signatures.json) and matches the version and SHA-256 of the [adopted agreement](https://github.com/Yamato-Security/yamato-security.github.io/blob/468e7435ba6446d211feaacb2885efc12c8b69ae/CLA.md). The local [signatures.json](signatures.json) preserves historical project-specific acceptances.

Follow the [organization verification instructions](https://github.com/Yamato-Security/yamato-security.github.io/blob/main/CLA-MAINTAINERS.md) to register a signer. A verified entry applies to other projects that use the same version. Use `/cla recheck` after registration. Repository-specific exemptions remain in [policy.json](policy.json).

## Enable actual merge enforcement (repository admin)

Adding a workflow alone does **not** prevent merges. An administrator must:

1. Merge this setup PR. Review and register the initial maintainer acceptance(s)
   before enabling the required check, so the first registry PR is not blocked
   by an empty registry. Do not fabricate signatures. Only a Recipient's own
   account goes in `recipient_account_ids`; other owners and maintainers sign.
2. Open **Actions → CLA → Run workflow** on the default branch. Leave the PR
   number empty to check every existing PR. It is normal for unregistered
   accounts to receive a failing status until verified records are added.
3. In **Settings → Rules → Rulesets**, or the existing branch protection rule,
   require pull requests and the **`cla/required`** status for `main` and any
   other protected merge targets. Preserve existing required checks. Select
   **GitHub Actions** as the expected source when offered. Require branches to
   be up to date so a policy/CLA change on the base branch cannot leave an old
   green result sufficient for merging. Review bypass permissions: a bypass
   can defeat enforcement.
4. Confirm on an unsigned test PR that merging is blocked, then confirm that a
   registered account passes. The action itself never accepts an agreement for
   a contributor, changes branch protection, or merges a PR.

Until those admin settings are active, `cla/required` is advisory. The setup
operator needs repository administration permission; a Maintain role cannot
finish this settings step.

### Reviewed ruleset template

After completing the bootstrap and signature steps above, an administrator
can create the additional CLA-only ruleset using [ruleset.json](ruleset.json):

```sh
gh api --method POST repos/Yamato-Security/hayabusa/rulesets \
  --input .github/cla/ruleset.json
```

This creates an active rule for the default branch: pull requests are required,
`cla/required` must come from GitHub Actions, branches must be up to date, and
no bypass actors are added. Existing rules remain in place; their stricter
requirements still apply. Review the target branches and any existing CLA
ruleset first; do not run this again to create duplicate rules. The JSON is a
template, not an automatically applied setting. Maintain access cannot activate
it. Verify both unsigned and signed PR behavior afterward.

## Security and limitations

- Privileged PR-target and comment runs check out only the repository's default
  branch, with persisted Git credentials disabled. They never execute PR code,
  use PR artifacts, or trust a proposed signature registry in the PR head.
- The action needs only contents/PR read access plus issue-comment and commit-
  status writes. The registry workflow runs independently of CLA Assistant and needs
  neither a personal access token nor contents-write permission. The checkout action is pinned to a full commit SHA.
- Author and commit pagination is checked. Missing/unlinked authors, incomplete
  responses, a changed CLA digest, and invalid registry data do not pass. The
  exact synthetic AI co-author email in [policy.json](policy.json) is metadata
  only; it never exempts a primary author or PR opener. GitHub links Claude's
  `noreply@anthropic.com` trailer to Anthropic's `claude` account, so that
  account's numeric ID is listed too and is skipped only for a co-author entry
  with that exact email. Do not add human authors, their accounts, or wildcards
  to either list. AI-assisted code still needs its actual rights holder's
  acceptance and provenance review.
- GitHub statuses are commit-wide. Openers of other open PRs with the same head
  also need coverage, preventing a signed duplicate PR from granting a green
  status to an unsigned opener. Closing such a PR triggers a recheck.
- The daily scan and manual dispatch cover PRs that predate installation and
  branches without the workflow. New PRs/commits trigger checks where the
  workflow is installed; keep the workflow synchronized to other base branches
  for immediate checks there. Required status settings must cover those branches.
- The check verifies recorded acceptance and listed author identities, not all
  real-world copyright ownership. Maintainers must still review employer rights,
  changed ownership, unlisted patch authors, and third-party licenses. A passed
  status is not legal clearance for every file in a proprietary release.

Run the tests with `python3 -m unittest discover -s tests/cla -v`. For a read-only
GitHub check, supply `GITHUB_TOKEN` through the environment and run
`python3 .github/scripts/cla_check.py --all-open --dry-run`.
