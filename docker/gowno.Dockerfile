FROM oven/bun:1 AS build
WORKDIR /app
COPY gowno/package.json gowno/bun.lock* gowno/package-lock.json* ./
RUN bun install --frozen-lockfile 2>/dev/null || npm ci
COPY gowno/ .
RUN bun run build

FROM oven/bun:1-slim
WORKDIR /app
COPY --from=build /app/dist dist
COPY gowno/serve.ts .
EXPOSE 3000
CMD ["bun", "serve.ts"]
