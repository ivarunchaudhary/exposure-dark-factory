Build and start from the repository root. The image context is `stage-1`. The process listens on `0.0.0.0` and reads `PORT` (default `8080`).

The image build writes a random 32-byte key to `/app/.exposure-export-key` (mode 600) after the copy, so every container of that image shares it. The key is not in the repo, not an environment variable, and not an API field. Do not mount over that path. A container from a different image build will not verify this image's export.

```sh
DOCKER_CONTEXT=colima-factory docker build -t exposure-stage-1 -f stage-1/Dockerfile stage-1 && DOCKER_CONTEXT=colima-factory docker run --rm -p 8080:8080 -e PORT=8080 exposure-stage-1
```
