FROM debian:bookworm-slim

RUN apt-get update && apt-get install -y --no-install-recommends clang && rm -rf /var/lib/apt/lists/*

WORKDIR /app
COPY src/parser.c /app/src/parser.c

RUN clang -fsanitize=address -fno-omit-frame-pointer -g -O1 /app/src/parser.c -o /app/parser

ENV ASAN_OPTIONS=detect_leaks=0:halt_on_error=1

ENTRYPOINT ["/app/parser"]