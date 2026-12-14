Build and start from the repository root. The image context is `stage-1`. The process listens on `0.0.0.0` and reads `PORT` (default `8080`).

```sh
DOCKER_CONTEXT=colima-factory docker build -t exposure-stage-1 -f stage-1/Dockerfile stage-1 && DOCKER_CONTEXT=colima-factory docker run --rm -p 8080:8080 -e PORT=8080 exposure-stage-1
```
