Build and start from the repository root. The image context is `stage-3`. The process listens on `0.0.0.0` and reads `PORT` (default `8080`). Open `http://127.0.0.1:8080/dashboard` for the operations page. The page itself needs no token; enter the ops token there to read the fleet.

The image build writes a random 32-byte key to `/app/.exposure-export-key` (mode 600) after the copy, so every container of that image shares it. The key is not in the repo, not an environment variable, and not an API field. Do not mount over that path. A container from a different image build will not verify this image's native export. That key is not used to accept a Stage 1 or Stage 2 snapshot.

```sh
DOCKER_CONTEXT=colima-factory docker build -t exposure-stage-3 -f stage-3/Dockerfile stage-3 && DOCKER_CONTEXT=colima-factory docker run --rm -p 8080:8080 -e PORT=8080 exposure-stage-3
```
