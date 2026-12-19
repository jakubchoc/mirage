# MIRAGE is stdlib-only — no pip install, no build step. A slim Python base is all
# it needs. The entrypoint is the CLI; docker-compose picks the subcommand.
FROM python:3.12-slim

WORKDIR /app
COPY mirage/ ./mirage/

ENV PYTHONUNBUFFERED=1
ENTRYPOINT ["python", "-m", "mirage"]
CMD ["--help"]
