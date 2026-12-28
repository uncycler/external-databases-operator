# Releasing

The app and the Helm chart are released together, with the same version, to
[Docker Hub](https://hub.docker.com/r/uncycler/external-databases-operator). They
share one repository, where the image has the tag `v0.1.0` and the chart `0.1.0`.

1. Check that CI passes on `main`.
2. Tag the commit and push the tag:

   ```sh
   git tag -a v0.1.0 -m v0.1.0
   git push origin v0.1.0
   ```

3. The [release workflow](../.github/workflows/release.yml) runs every test again,
   publishes the signed image and chart, and creates a GitHub release with
   `install.yaml`.

Never move a tag: release a new version instead.

## Setup

The workflow needs an environment named `default` in the settings of the GitHub
repository, with the secrets `DOCKERHUB_USERNAME` and `DOCKERHUB_TOKEN`. The token
must be allowed to write to the repository.
