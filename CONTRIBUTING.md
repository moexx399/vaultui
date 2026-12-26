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

## Releasing

Releases are cut from `main`:

```bash
changie batch auto     # or: changie batch v1.2.3
changie merge
git add .changes CHANGELOG.md
git commit -m "Release $(changie latest)"
git tag "$(changie latest)"
git push origin main "$(changie latest)"
```

The tag triggers `.github/workflows/release.yml`. It builds the binaries with
GoReleaser, then waits for approval of the `release` environment (open the run
in the Actions tab and choose **Review deployments**). Once approved, it attests
the files and publishes the GitHub release, with `.changes/<version>.md` as the
release notes.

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
