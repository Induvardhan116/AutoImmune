FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y clang libclang-rt-14-dev && rm -rf /var/lib/apt/lists/*
WORKDIR /app
COPY src/packet.c /app/src/packet.c
RUN clang -fsanitize=address -fno-omit-frame-pointer -g -O1 /app/src/packet.c -o /app/packet
ENV ASAN_OPTIONS=detect_leaks=0:halt_on_error=1
ENTRYPOINT ["/app/packet"]
