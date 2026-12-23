# Docker Reproducibility (`docker/`)

The container build and local CUDA vLLM compose definitions live at the repository root (`../Dockerfile` and `../docker-compose.yml`) so build contexts include `src/`, `data/`, `benchmarks/`, and `package.json`:

```bash
# Run API + local CUDA vLLM (Qwen3.5-4B-AWQ)
docker compose up -d

# Run reproducible benchmarks inside the container
docker compose run --rm api npm run benchmark
```
