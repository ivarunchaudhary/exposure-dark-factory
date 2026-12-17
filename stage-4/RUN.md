Build and start from the repository root. The image context is `stage-4`. The process listens on `0.0.0.0` and reads `PORT` (default `8080`). Open `http://127.0.0.1:8080/dashboard` for the operations page. The page itself needs no token; enter the ops token there to read the fleet.

The image build writes a random 32-byte key to `/app/.exposure-export-key` (mode 600) after the copy, so every container of that image shares it. The key is not in the repo, not an environment variable, and not an API field. Do not mount over that path. A container from a different image build will not verify this image's native export. That key is not used to accept a Stage 1, Stage 2 or Stage 3 snapshot.

A Stage 3 import is unsigned. It keeps cached response text verbatim, adds no amendments or acceptances, and sets `predecessor_floor` to the document's highest accepted day. After that import, a scan before that day is stale, and `known` must be at least that day.

```sh
DOCKER_CONTEXT=colima-factory docker build -t exposure-stage-4 -f stage-4/Dockerfile stage-4 && DOCKER_CONTEXT=colima-factory docker run --rm -p 8080:8080 -e PORT=8080 exposure-stage-4
```
