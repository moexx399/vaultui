# Contributing

## Development

```bash
go test -race ./...
go vet ./...
```

The end-to-end test starts `vault server -dev` and uses a throwaway vaultctx
config; it is skipped unless `vault` and `vaultctx` are on `PATH`.

## Changelog

Every user-visible change needs a changelog fragment created with
[changie](https://changie.dev):

```bash
go install github.com/miniscruff/changie@latest
changie new
```

Commit the generated `.changes/unreleased/*.yaml` with your change. CI fails
pull requests without a fragment unless they carry the `skip-changelog` label.
Dependabot PRs get a `Dependencies` fragment (a patch bump) pushed to their
branch automatically by `.github/workflows/dependabot-changie.yml`.
GitHub Actions updates are the exception: they get no fragment, because that
workflow has write access and would run the new action before review.
Do not edit `CHANGELOG.md` by hand; changie generates it.

CI doesn't start by itself after the fragment is pushed to a Dependabot PR. Check
the PR's changes, then choose **Approve workflows to run** in its merge box.
Without that, the required checks stay missing and the PR can't be merged.

## Releasing

`main` only takes pull requests with green CI, so a release starts as one. From
an up-to-date `main`:

```bash
git switch main && git pull --ff-only
version=$(changie next auto)   # or: version=v1.2.3
git switch -c "release/$version"
changie batch "$version"
changie merge
git add .changes CHANGELOG.md
git commit -m "Release $version"
git push -u origin "release/$version"
gh pr create --base main --fill
```

The `release/` branch name exempts the PR from the changelog check. Wait for CI,
then merge the PR, before any other PR: changes merged in between would be
released without being in the notes. Then find the merge commit on `main`:

```bash
version=v1.2.3   # the version you just merged
commit=$(gh pr view "release/$version" --json mergeCommit --jq .mergeCommit.oid)
git fetch origin main
gh run list --commit "$commit"
```

Once CI is green on that commit, tag it and push only the tag:

```bash
git tag "$version" "$commit"
git push origin "$version"
```

Never tag the commit on the release branch or an older commit.

The tag triggers `.github/workflows/release.yml`. It stops if the tagged commit
isn't on `main`. Tags can't be moved or deleted, so release a new version if that
happens. Otherwise it builds the binaries with GoReleaser, then waits for approval
of the `release` environment (open the run in the Actions tab and choose **Review
deployments**). Once approved, it attests the files and publishes the GitHub
release, with `.changes/<version>.md` as the release notes.

If a job fails, re-run the failed jobs. That is safe at any point: nothing is
public until the last step, and a published release is left alone. GitHub allows
approvals and re-runs for 30 days; after that, release a new version. Published
releases can't be changed, so fix a bad one with a new version too.

[homebrew-tap](https://github.com/moexx399/homebrew-tap) and
[scoop-bucket](https://github.com/moexx399/scoop-bucket) check for new releases
every few hours and update themselves, so this repository needs no token for
them. To update them right away, run their **update packages** workflow. They
expect the current archive names, `checksums.txt` and attestations. Change the
description, homepage or dependencies of the packages in those repositories.
